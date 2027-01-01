# Operator Guide

This guide is for the people who install and run Streamscope AI. It covers networking, TLS,
monitoring, backups, recovery and updates.

**Choose how to run Streamscope.** All three options use the same container images and the same
installer, `ssai-stow`. You do not need to build anything from source.

| What you need | Choose | Where to start |
|---|---|---|
| A local evaluation or a single Docker host with its own database | Docker | [Quick start](#quick-start) |
| A self-contained system with an operating system, applications and database on one VM | VM appliance | [Size the VM](#vm-sizing) |
| A gateway and control plane that can scale across pods in your cluster | Kubernetes | [Prepare the cluster](#what-you-need-1) |

The VM supports offline installation, automatic boot checks and off-host backups. It keeps two
system versions so you can switch between them during an upgrade or rollback (A/B updates).
On Kubernetes, you can use managed PostgreSQL or run PostgreSQL in the cluster.

**How to read this guide**

- Read [section A](#a-how-streamscope-is-delivered) to get the installer or prepare an offline site.
  Then follow the instructions for your deployment. You can skip the other two.
- Use [section E](#e-settings--environment-reference) for settings and monitoring on any deployment.
  If you host your own models with vLLM, see [section H](#h-serving-your-own-models-with-vllm).
- Once you can sign in, follow the [Admin Guide](ADMIN_GUIDE.md) to set up providers, workspaces,
  users and policies in the web console. The [Portal Guide](PORTAL_GUIDE.md) covers the user
  portal and the `ssai` command-line tool.

## Words used in this guide

| Term | What it means |
|---|---|
| Gateway | The service that receives requests from AI tools, applies your rules and contacts model providers. |
| Console | The website administrators use to manage the platform and their organisations. Users access their tools through the portal. |
| Control plane | The admin API and the services that manage configuration, accounts and audit records. |
| Tenant | An organisation with its own users and policies. The system tenant holds platform settings. |
| Release | A version of Streamscope with a matching installer and container images. |
| Replica | One running copy of a service. Several copies can share the workload. |
| Retention | How long you keep records such as audit events and conversation history. |

## Quick start

To try Streamscope on your own computer, follow the [Docker instructions](#g-docker-deployment).
With the default settings, only your computer can reach the services.

1. Check that you have [Docker, Compose and enough free memory](#what-you-need-2).
2. [Run the installer](#step-1--install). Enter your email address and accept the other defaults.
   The installer creates two administrator accounts with separate passwords.
3. [Set up the organisation](#step-2--set-up-the-organisation-in-the-console). You need access
   to a model provider to complete the test.
4. [Send a test request](#step-3--check-it-works). Look for it in **Audit log** to see how
   many tokens it used and which policies applied.

## Operating tasks

1. **Get the installer.** [Download it](#getting-the-installer) or [prepare a mirror](#sites-without-internet).
2. **Install one deployment.** Choose [Docker](#g-docker-deployment), the [VM appliance](#b-install-the-vm-appliance)
   or [Kubernetes](#f-kubernetes-deployment).
3. **Verify access.** Check [Docker](#step-3--check-it-works), [VM](#verification) or
   [Kubernetes](#step-4--verify-the-install) before inviting users.
4. **Protect your data.** Set up [Docker backups](#backups), [VM backups](#backup--restore)
   or [Kubernetes database backups](#backups-ha-and-scaling). Test recovery before relying on them.
5. **Monitor the services.** [Configure metrics](#monitoring--prometheus-metrics) and
   [look up alerts](#find-an-alert).
6. **Plan updates.** Follow the procedure for [Docker](#day-2--change-settings-upgrade-and-roll-back),
   [VM](#updates--rollback) or [Kubernetes](#day-2--upgrade--rollback).

## Contents

- [Words used in this guide](#words-used-in-this-guide)
- [Quick start](#quick-start)
- [Operating tasks](#operating-tasks)

- **[A. How Streamscope is delivered](#a-how-streamscope-is-delivered)**
  - [What you need](#what-you-need)
  - [Getting the installer](#getting-the-installer)
  - [Audit a release](#audit-a-release)
  - [Sites without internet](#sites-without-internet)
- **[B. Install the VM appliance](#b-install-the-vm-appliance)**
  - [VM sizing](#vm-sizing)
    - [Estimate memory at the busiest time](#estimate-memory-at-the-busiest-time)
    - [Estimate storage for your retention period](#estimate-storage-for-your-retention-period)
    - [Check your estimate after installation](#check-your-estimate-after-installation)
  - [Prerequisites (operator workstation)](#prerequisites-operator-workstation)
  - [Step 1 — Run the guided installer](#step-1--run-the-guided-installer)
  - [Step 2 — Boot the VM](#step-2--boot-the-vm)
  - [Verification](#verification)
  - [Advanced & reference](#advanced--reference)
  - [Secrets & security model](#secrets--security-model)
  - [Rotating `AUTH_SECRET`](#rotating-auth_secret)
  - [Changing `ENCRYPTION_KEY`](#changing-encryption_key)
  - [Replacing `INTERNAL_SERVICE_SECRET`](#replacing-internal_service_secret)
  - [TLS modes](#tls-modes)
  - [First-boot lifecycle](#first-boot-lifecycle)
  - [MAC pinning](#mac-pinning)
- **[C. Per-platform install recipes](#c-per-platform-install-recipes)**
  - [Creating the VM with OpenTofu (TrueNAS and others)](#creating-the-vm-with-opentofu-truenas-and-others)
  - [The release's OpenTofu package](#the-releases-opentofu-package)
  - [Other hypervisors and clouds](#other-hypervisors-and-clouds)
- **[D. Day-2 operations](#d-day-2-operations)**
  - [Updates & rollback](#updates--rollback)
  - [Automating the admin API (operator key)](#automating-the-admin-api-operator-key)
  - [Backup & restore](#backup--restore)
  - [Backups kept on the appliance](#backups-kept-on-the-appliance)
  - [Disk pressure](#disk-pressure)
  - [Recovery playbook (appliance)](#recovery-playbook-appliance)
  - [`ssai-stow` reference](#ssai-stow-reference)
  - [Changing the install settings](#changing-the-install-settings)
  - [Changing the network settings](#changing-the-network-settings)
  - [Changing the SSH sources](#changing-the-ssh-sources)
  - [Duplicate an install (clone)](#duplicate-an-install-clone)
- **[E. Settings & environment reference](#e-settings--environment-reference)**
  - [Secrets and installation answers](#secrets-and-installation-answers)
  - [Extensions: web search and the prompt-injection classifier](#extensions-web-search-and-the-prompt-injection-classifier)
  - [Public URLs and caller addresses](#public-urls-and-caller-addresses)
  - [Allow access to private services](#allow-access-to-private-services)
  - [Secret stores](#secret-stores)
    - [Set up a store](#set-up-a-store)
    - [Choose the kind](#choose-the-kind)
    - [Kubernetes: no secret to keep](#kubernetes-no-secret-to-keep)
    - [Secrets that are files](#secrets-that-are-files)
    - [When a key or the store changes](#when-a-key-or-the-store-changes)
  - [Browser access and proxy authentication](#browser-access-and-proxy-authentication)
  - [Limit where administrators connect from](#limit-where-administrators-connect-from)
  - [Request limits, memory and cache capacity](#request-limits-memory-and-cache-capacity)
    - [Gateway memory examples](#gateway-memory-examples)
  - [Monitoring — Prometheus metrics](#monitoring--prometheus-metrics)
  - [Set up monitoring](#set-up-monitoring), [Read the tiles](#read-the-tiles), [Find an alert](#find-an-alert)
  - [Find an alert](#find-an-alert)
  - [PostgreSQL metrics](#postgresql-metrics)
    - [PostgreSQL alerts](#postgresql-alerts)
- **[F. Kubernetes deployment](#f-kubernetes-deployment)**
  - [What you need](#what-you-need-1)
  - [Step 1 — Prepare the database](#step-1--prepare-the-database)
  - [Step 2 — Write your values](#step-2--write-your-values)
  - [Step 3 — Install with `ssai-stow`](#step-3--install-with-ssai-stow)
  - [Step 4 — Verify the install](#step-4--verify-the-install)
  - [Day-2 — Upgrade & rollback](#day-2--upgrade--rollback)
  - [Day-2 — Diagnostics & recovery](#day-2--diagnostics--recovery)
  - [Hardening](#hardening)
  - [Backups, HA, and scaling](#backups-ha-and-scaling)
- **[G. Docker deployment](#g-docker-deployment)**
  - [What you need](#what-you-need-2)
  - [Step 1 — Install](#step-1--install)
  - [Step 2 — Set up the organisation in the console](#step-2--set-up-the-organisation-in-the-console)
  - [Step 3 — Check it works](#step-3--check-it-works)
  - [Step 4 — Connect a coding agent or the CLI](#step-4--connect-a-coding-agent-or-the-cli)
  - [Going beyond your own machine](#going-beyond-your-own-machine)
  - [Day-2 — Change settings, upgrade and roll back](#day-2--change-settings-upgrade-and-roll-back)
  - [Hardening](#hardening-1)
  - [Backups](#backups)
  - [Processor architecture](#processor-architecture)
- **[Advanced topics](#advanced-topics)**
- **[H. Serving your own models with vLLM](#h-serving-your-own-models-with-vllm)**
  - [Configure the replicas](#configure-the-replicas)
  - [Check engine metrics](#check-engine-metrics)
  - [Set capacity per engine](#set-capacity-per-engine)
  - [Set timeouts for queued requests](#set-timeouts-for-queued-requests)
  - [Choose where to apply priority](#choose-where-to-apply-priority)

---

## A. How Streamscope is delivered

Each release has a version tag (`v<version>`) that never changes. The signed release includes
the container images, installer, Helm chart, VM operating system bundle, disk images and
[OpenTofu package](#the-releases-opentofu-package).

### What you need

- Install **Docker** on the computer you use to fetch the installer. You need it even if you
  plan to run Streamscope on a VM or Kubernetes. Each deployment section lists its other requirements.
- Make sure that computer and the hosts that run Streamscope can reach the GitHub Container Registry
  (`ghcr.io`) or your [local mirror](#sites-without-internet).

The public registry needs no sign-in. If you use a mirror, replace `ghcr.io/norvexlabs` in the
commands with your mirror's prefix. Some commands use `<registry>` for this value.

### Getting the installer

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh --version        # the installer's release and its Stowage version
sh streamscopeai.sh …                # Docker install; `k8s …` and `vm create …` for the other shapes
```

Use `--pull always` to fetch the current installer. Otherwise Docker may reuse an older copy.

**If the installer refuses to run**, check the message before you retry. The script checks
the latest release on your channel in the registry or mirror before it chooses a release.
This check applies to installs, `vm create`, `vm seed`, `k8s install`, upgrades,
`reset-db --new-baseline`, `tune`, `describe`, `schema`, audits, SBOMs and mirror exports.

If a newer release exists, the script stops with exit code 1. Run the download command it prints,
then repeat your command. If you need a specific release, use the table below.

| What you ran | Why it is refused | What to do |
|---|---|---|
| Install or upgrade with an outdated script | A newer version exists. | Run the download command in the message. |
| Select an older release | You need to specify the version. | Use `upgrade --version <version>`, `k8s upgrade --version <version>` or `audit --version <version>`. |
| Rebuild from an older backup | The latest installer targets a different version. | Use the matching installer with `env STOWAGE_PINNED=1 sh streamscopeai.sh …`. |
| Change a Kubernetes installation with another release's installer | The operation must keep the current release (exit code 3). | Run the printed `docker run … installer@sha256:…` command to get the matching installer. Repeat your operation. |

The Kubernetes version check applies to `k8s provision`, `k8s secrets`, `k8s kit`,
`k8s reset-db` without `--new-baseline` and `k8s upgrade` with `--values`, `--given`,
`--kit`, registry or sysctl flags.

If you also want to upgrade, add `--version <version>` when changing values, registry or
sysctl options. With `--given` or `--kit`, run `k8s upgrade --version <version>` first.
Then repeat the change with the new release's installer.

**When the latest release check does not block a command**

- `--offline` skips registry access. `--version` selects a specific release.
- With `--json` or `--sarif` the script writes a warning to standard error.
- If the registry is unreachable, the installer warns once that it could not check.
- Commands that use the installed release skip the channel check. These include `status`,
  `provision`, `rollback`, `reset-db` without `--new-baseline`, `secrets`, `kit`, `updates`
  and other `k8s` and `vm` commands not listed above. Kubernetes changes still require
  the matching installer where indicated.
- The installed `<dir>/ssai-stow` and the VM's own installer skip the latest release check.

**Run the installer on your workstation.** Where this guide says `ssai-stow k8s …`, run
`sh streamscopeai.sh k8s …`. Use the same substitution for `vm` and `mirror`.

The POSIX script unpacks `ssai-stow` into a private directory, runs it and removes it. The installer
includes the release manifest, deployment definition and the release signers it trusts. Docker keeps a copy at
`<dir>/ssai-stow`. The VM includes one in its operating system. To copy the bootstrap script to
another computer, print it with `ssai-stow script`.

The installer rejects unsigned releases and signatures from signers it does not trust. This applies to
upgrades and to versions you select explicitly.

### Audit a release

**The idea.** A software bill of materials (SBOM) lists the components in a release. Each image,
installer, OS bundle and disk has an SPDX SBOM attested by the release's signer. The image lists
include Rust dependencies compiled into binaries and packages bundled into the console. An image scan
alone can miss these. The admin API image includes the `ssai` CLI for every supported client platform,
so its signature, SBOM and audit cover those downloads too.

**Example.** On your workstation, run `sh streamscopeai.sh audit` to check the attestations and
scan the images and installer for known vulnerabilities. Run a separate audit with `--os` for the VM
operating system and disks.

The full command is
`ssai-stow audit [--version V] [--fail-on gate|high] [--os] [--all | --json | --sarif] [--db FILE]`.

Read the first line. It says `OK: nothing needs your attention.` or tells you how many
findings need action. A finding needs action if it is high or critical, has an upstream fix and has
neither an active acceptance nor a “not affected” assessment.

For each affected artifact, the report identifies who is responsible and what fixes it. The table
shows severity, advisory, CVEs, package, installed and fixed versions, status and description. Other
artifacts get one line each. The table requires installer 2026.12.37 or later. Check with
`sh streamscopeai.sh --version`. Colours appear only in a terminal.

| If you want to | Use |
|---|---|
| See every finding, including `accepted until <date>: <reason>` | `--all` |
| Import results into a code scanner | `--sarif` (SARIF 2.1.0) |
| Check whether the release still passes its own acceptance rules | `--fail-on gate`. Exit code 1 means it fails. Expired acceptances count again. Releases before 2026.12.31 have no recorded gate and fail this check. |
| Count accepted findings at your chosen severity too | `--fail-on <severity>` |
| Supply the scanner database offline | `--db FILE` |

The report tells you whether the release gate ran and whether it passes today. For Go packages, the
signed vulnerability statement (VEX) can show that the program does not link the affected code. The
report marks these findings as unaffected.

To use your own tools, run `ssai-stow sbom export DIR [--version V]`. This writes verified
SPDX and OpenVEX files for tools such as `grype --vex` and `trivy --vex`. Both commands support
`--registry` and `--registry-ca`. A mirror export includes the scanner and SBOMs.

### Sites without internet

**The idea.** An offline installation gets signed releases from a registry inside your network.

**Example.** If you use Docker only, you can leave VM disks out of the archive.

Run a local registry (a **mirror**) at the offline site. Export the release on a connected computer,
transfer the archive as one file and import it at the site.

```bash
# On a machine with internet:
ssai-stow mirror export [--channel stable] [--version V] [--output FILE] [--disks qcow2,ova|none] \
                        [--shapes docker,kubernetes,kairos]
# On the site, signed in to the mirror with `docker login`:
ssai-stow mirror import streamscopeai-<tag>.oci.tar --to <mirror>/streamscopeai [--registry-ca ca.pem]
```

The archive preserves the release, images, installer, chart, OS bundle and disk images byte for byte.
Their signatures still verify after import.

| To change the export | Option |
|---|---|
| Pin a release or cross a schema barrier one release at a time | `--version` (default is the latest release on the channel) |
| Include only certain disk formats | `--disks` |
| Include only the deployments you use | `--shapes`. Omit `kairos` to exclude the OS bundle and all disks, which account for most of the archive. |

Point each installation at your mirror.

| Shape | Install from the mirror |
|---|---|
| Docker | `ssai-stow --registry <mirror>/streamscopeai --registry-ca ca.pem` |
| Kubernetes | `ssai-stow k8s install --image-registry <mirror>/streamscopeai --registry-ca ca.pem` |
| VM | `ssai-stow vm create --registry <mirror>/streamscopeai --registry-ca ca.pem` |

Use `--registry-ca` for the mirror's certificate authority (CA). Supply only certificates in PEM
format. Kubernetes nodes pull images themselves, so they must already trust this CA.

The installer remembers the mirror. Both `updates` and upgrades use it. Transfer each new release the
same way.

**If the mirror requires authentication**, create a separate login for each installation. You can then
revoke one without interrupting the others. Pass `--registry-login-file FILE` or use `-` for
standard input. Supply a Docker configuration with one entry,
`{"auths": {"<host>": {"auth": "<base64 of user:password>"}}}`.

| Deployment | How the installer uses the login | How to change it |
|---|---|---|
| Docker | Stores it beside the installation directory, readable only by you. Without it, Docker uses your own `docker login`. | Run `ssai-stow registry-login FILE\|-` or use `--remove` to delete it. |
| VM | `vm create` sends it over SSH during installation. | Run `sudo ssai-stow registry-login -` on the VM. |
| Kubernetes | `k8s install` writes the release's image pull Secret. | Supply the file to `k8s upgrade`. Omit it to keep the current Secret. |

`status` shows only the registry host. `secrets export` excludes the login.

---

## B. Install the VM appliance

You prepare the disk and configuration on your workstation. The VM installs Streamscope the
first time it starts. Keep your SSH private key available so you can [check the installation](#verification).

### VM sizing

**For 200 people using coding agents, start with 4 vCPUs, 8 GB of RAM and 60 GB of data space**
for the workload below. The example assumes 40 simultaneous 256,000-token requests at peak,
200 calls per person per day, 30 days of history and off-VM backups. The installer adds the
operating system space separately.

To size your own VM, estimate two things. **Peak activity** determines how much memory you need.
**Daily activity** determines how much history you store. A person can send hundreds of requests
a day while only one of them uses memory at a time.

| VM | vCPUs | RAM | Data space |
|---|---:|---:|---:|
| Minimum accepted by `vm create` | 2 | 4 GB | 20 GB |
| Installer default | 4 | 8 GB | 40 GB |
| Example below, 200 users and 30 days | 4 | 8 GB | 60 GB |

#### Estimate memory at the busiest time

**Example.** You have 200 users. Suppose one in five has a model request running at the
busiest time. That gives you **200 × 20% = 40 simultaneous requests**. If an agent runs
several requests in parallel, count each one. Include requests waiting for model capacity.

Use the upper end of these measured ranges for a first estimate. A **turn** is one request
to a model. Opening an existing conversation in the portal uses a different service.

| Operation | 256,000 tokens | 1 million tokens |
|---|---:|---:|
| One turn in progress on the gateway | 8–15 MiB | 45–65 MiB |
| One session opening in the portal (admin API) | About 25 MiB | About 97 MiB |

For these 256,000-token turns, the gateway uses about 200 MiB before you add the requests.
Each simultaneous turn adds up to about 15 MiB in this example.

| What you know | How to estimate gateway memory for 200 people |
|---|---|
| 40 requests run at once | 200 MiB base + 40 × 15 MiB = **800 MiB** |
| One in five people has a request running | 15 MiB ÷ 5 = 3 MiB per person. 200 MiB base + 200 × 3 MiB = **800 MiB** |

Use either calculation. They describe the same workload. If four people also open
256,000-token sessions at once, allow another **4 × 25 MiB = 100 MiB** in the admin API.

**Convert gateway memory to VM RAM.** For these examples, aim to use at most 70% of the
gateway allocation at peak. This is a planning margin. Divide your gateway estimate by 0.70
and then by 0.20, since the gateway gets 20% of VM RAM up to its 8 GB ceiling.
For 200 users, 800 MiB ÷ 0.70 ÷ 0.20 is about 5.6 GiB. Round up to at least the recommended
8 GB for this workload. Check the other services against their own limits below.

An 8 GB VM gives the gateway about 1.6 GB, leaving room for caches and other work.
Start with the default 4 vCPUs and check CPU use at peak times.

| If your 200 users work differently | Gateway estimate including its base | VM RAM to try first |
|---|---:|---:|
| 20 simultaneous 256,000-token turns | 200 + 20 × 15 = 500 MiB | 8 GB |
| 40 simultaneous 256,000-token turns | 200 + 40 × 15 = 800 MiB | 8 GB |
| 80 simultaneous 256,000-token turns | 200 + 80 × 15 = 1,400 MiB | 16 GB |
| 40 simultaneous million-token turns | 200 + 40 × 65 = 2,800 MiB | 32 GB |

Request size, tools and caching all affect memory use. For examples with smaller requests
and with recorded coding sessions, see [Gateway memory examples](#gateway-memory-examples).

#### Estimate storage for your retention period

**Example.** Assume 200 model requests per user per day. This is a planning choice.
An agent can make several model requests for one instruction. Count the calls in a typical
day for your team and divide by the number of people using the service that day.

The storage figures come from a separate test with a mix of short and long sessions.
It measured weekly growth of about 127 MB for 11,700 calls and 229 MB for 23,400 calls.
Your coding agents may store more data per call than this workload.
That is roughly **10–11 KB per call** for audit data, conversation turns and stored content.
Use 11 KB for this example. Replace it with your own daily growth once you have measurements.
Large tool results, documents, images and audio can change this figure considerably.

| Step | Calculation for 200 users | Result |
|---|---|---:|
| Daily history per user | 200 calls × 11 KB | 2.2 MB |
| Daily history for the team | 200 users × 2.2 MB | 440 MB |
| History for 30 days | 440 MB × 30 | 13.2 GB |
| Allow up to one more week because history expires in weekly blocks | 440 MB × 37 | 16.28 GB |
| Add an example allowance for images, other database files, buffers and temporary space | 16.28 GB + 20 GB | 36.28 GB |
| Aim for at most 70% disk use | 36.28 GB ÷ 0.70 | About 52 GB |
| Round up for growth | Choose the VM's data allocation | **60 GB** |

The 20 GB allowance and 70% target are planning choices. The appliance starts
[shortening retention](#disk-pressure) at 75%. If you keep [backups on the VM](#backups-kept-on-the-appliance),
add the size of all retained archives before dividing by 0.70. Allow space for restore copies too.

For other team sizes, use the same calculation with your own users, daily calls and retention.
At 200 calls per person per day, each user adds about **81 MB of history** for a 30-day
policy including the extra week. The following estimates use decimal storage units.

| Daily users | History for 30 days plus one week | Data space to start with, including the same allowance and spare space |
|---:|---:|---:|
| 50 | 4.07 GB | 40 GB |
| 100 | 8.14 GB | 50 GB |
| 200 | 16.28 GB | 60 GB |
| 400 | 32.56 GB | 80 GB |

**If models run code with MCP tools**, count each tool call of a program as a call of its own.
The audit keeps it like a direct call. In a test with answers of 10 KB, each call added about
3.3 KB, because PostgreSQL compresses the answers. So 100,000 calls a day add about **0.3 GB a
day**. The test answers were very regular text: yours may compress less. An answer is kept up to
64 KB. Multiply your daily figure by your retention plus seven days, and add it to the history.

**If several organisations share the VM**, use the longest retention period for a
conservative disk estimate. Each organisation's records expire on its own schedule.
PostgreSQL can release a whole weekly partition only after the longest period has passed.

**Use your own figures.** Add seven days to the retention period you chose. Multiply that number
by daily users and by MB per user per day. Divide by 1,000 to convert MB to GB. Add the space
for other files and local backups, then divide the total by 0.70. Round up.

**Check the total disk size printed by `vm create`.** It adds two operating system slots
for upgrades and rollback plus a recovery system. For example, `a 43 GiB disk (the OS 23 GiB, the app 20 GiB)`
means the 20 GiB is available for application data. Do not add the OS twice.

#### Check your estimate after installation

1. During a busy period, open the row **Resources** of the [dashboard](#monitoring--prometheus-metrics) and check
   the CPU and the memory of each service. Then open the chart **Limits reached**: the gateway also limits how much
   [memory requests can share](#request-limits-memory-and-cache-capacity).
2. Run `ssai-stow status` at the same time each day during the first week. Compare the change
   in disk use with your estimate. Account for local backups and any data that expired.
3. Adjust the VM before the next increase in load. If you add RAM, the appliance recalculates
   service limits at the next boot.

| Service | Share of VM RAM at startup | Maximum |
|---|---:|---:|
| Database | 30% | 16 GB |
| Gateway | 20% | 8 GB |
| Admin API | 10% | 4 GB |

The database uses a quarter of its share for its cache. Each of these services has a
minimum limit of 512 MB.
At boot, the `network` profile adjusts network settings to the VM size and gateway workload.

### Prerequisites (operator workstation)

- **Docker**, to fetch the installer (§ A).
- An **SSH key pair**. You cannot sign in with a password over SSH or at the console. SSH allows four
  authentication attempts. If your agent holds more keys, use
  `ssh -i <key> -o IdentitiesOnly=yes`. SSH disables port, agent and X11 forwarding. It closes
  unresponsive sessions after 10 minutes.
- **DNS names** for the five routes the appliance serves over HTTPS (see *TLS modes*): the console,
  the API, the gateway, and the two metrics endpoints.
- For `--tls dns-cloudflare`: a **Cloudflare API token** with *Zone → DNS → Edit* on each name's zone.
- To have the VM created for you rather than by hand: [OpenTofu](https://opentofu.org) and an
  OpenTofu root of your own (see [section C](#c-per-platform-install-recipes)).

### Step 1 — Run the guided installer

```bash
sh streamscopeai.sh vm create --platform <platform>
```

Replace `<platform>` with a name from [section C](#c-per-platform-install-recipes).
The installer asks for any information you did not supply with flags.

1. **Choose the platform.** The installer offers only platforms with a disk in the release. Options
   include `truenas`, `proxmox`, `libvirt`, `vmware`, `hyperv`, `azure`, `gcp` and `aws`. This
   determines the disk format and configuration method.
2. **Configure the machine.** Enter the hostname, administrator name and SSH public key. Choose DHCP
   or supply `--address A/P`, `--gateway` and `--dns`. The time zone defaults to UTC (`--timezone`).

   **Check SSH access before you continue.** On AWS, Azure and Google Cloud, omitting `--ssh-allow`
   allows only your workstation's public IPv4 address. The installer looks it up through an internet
   service and stops if the lookup fails. This default blocks SSH over IPv6. Other platforms allow all
   sources by default and print a warning.

   If your address changes, for example when you use a VPN, supply the operators' addresses with
   `--ssh-allow`. Otherwise you may lose access. See [Change SSH sources](#changing-the-ssh-sources)
   and *Lost SSH* in the [recovery playbook](#recovery-playbook-appliance).
3. **Configure Streamscope.** Choose the TLS mode and five domains. Enter the platform administrator's
   email, the organisation and its administrator, and the addresses allowed to scrape metrics.
4. **Wait for the disk check.** The installer downloads the platform image and verifies it against the
   release. If the release has no disks, the VM starts from the newest disk set on its channel. It
   writes the selected release's OS on first boot and restarts once more before installation.
5. **Collect the configuration.** For a hypervisor you get `<hostname>-seed.iso`. For a cloud platform
   you get `<hostname>-user-data.yaml`. Follow the printed steps to create the VM yourself or use
   [OpenTofu](#c-per-platform-install-recipes). To repeat the command for the same hostname, move the
   previous seed first. The installer will not overwrite it.

**Protect the seed.** When `vm create` needs to send data over SSH, the seed contains a one-time SSH
host key. Only you can read the generated file. Keep it as private as the key. This applies to
`--secrets`, secret inputs and a `byo` certificate.

The VM generates its encryption key, signing secret and database passwords during a fresh
installation. They stay on the VM until you [export them](#secrets--security-model). Cloudflare tokens
and `byo` certificates also stay out of the seed.

| What you supply | How to supply it |
|---|---|
| Cloudflare token | Use the `--answers` file. `vm create` rejects secret values in `--set`. |
| Your own certificate | Use `--cert`, `--key` and optionally `--ca`, or the `tls` section of the answers file. |
| Exported secrets | Use `--secrets`. The export restores the Cloudflare token. You cannot supply a separate `byo` certificate with this flag. In that case, start in another mode and switch to `byo` by running the installer again. |

The installer checks your inputs before you create the VM. First boot waits for delivery over SSH
using the one-time host key.

**If you create the VM by hand**, protect `<hostname>.given` beside the seed. It contains the supplied
values **in plain text**. Run the exact delivery command printed by `vm create`. It checks the key
against the adjacent `.known_hosts` file and deletes both files after successful delivery. A plain
`ssh … install --given -` skips those safeguards.

| What you see | What to do |
|---|---|
| `status` says the VM is not installed and `install` asks for `--given` | Run the printed delivery command. |
| You lost the file | Use `install --new-secrets` and supply the inputs again with `--cert`, `--key`, `--ca` and `--answers` as needed. |
| SSH rejects the one-time key after a reboot | A boot after installation starts retires that key. Verify the VM's own key on its console before running the printed command without its host-key options. |

If an input is still missing, the installer names it at the end so you can supply it over SSH.

```bash
ssh -t <user>@<vm> sudo ssai-stow install             # asks for what is still due, then installs
```

**Choose your SSH key.** By default the installer uses your username. It looks for a P-384
`~/.ssh/id_ecdsa.pub`, then `id_ed25519.pub` and `id_rsa.pub`. It reports and skips P-256
keys such as those created by `ssh-keygen -t ecdsa` without `-b 384`. If you added a P-384
key after creating a VM with the old default, specify `--ssh-key ~/.ssh/id_ed25519.pub`
for that VM. Keep the private key beside the `.pub` file so `vm create` uses only that key.
Otherwise limit the SSH agent to four keys.

**Flags for `vm create`.** In a terminal, the installer prompts for missing values.

| Flag | Description |
|---|---|
| `--platform P` | The target platform (above). |
| `--out DIR` | Where the disk and the seed are written (default: the current directory). |
| `--hostname H` | The VM's host name (default `streamscopeai`). |
| `--user U` and `--ssh-key FILE` | Administrator name and public key. The administrator has passwordless `sudo`. See the key selection order below. |
| `--network dhcp\|static`, `--address A/P`, `--gateway G`, `--dns D,…` | Set IPv4 networking. You can [change it later](#changing-the-network-settings). |
| `--ipv6` [`--address6 A/P` [`--gateway6 G`]] | Enable router advertisements and, with DHCP, DHCPv6. You can also add a static address. `--gateway6` requires `--address6`. IPv6 is off by default. |
| `--ssh-allow CIDR,…` | Allow IPv4 or IPv6 sources. Include your own address. The platform defaults are in step 1. `0.0.0.0/0,::/0` allows everyone. |
| `--timezone ZONE` | IANA zone name, e.g. `Europe/Paris`. |
| `--tls MODE` `--domains route=host,…` | How the appliance serves (see *TLS modes*). |
| `--cert FILE` `--key FILE` `--ca FILE` | The `byo` certificate, its key and its issuing CA, sent over SSH to the first install. Give `--ca` for a private CA: without it the chain is checked against your workstation's trusted CAs. |
| `--http-port N` `--https-port N` | Move the front's ports. |
| `--set KEY=VALUE`, `--answers FILE` | Use [installation answers](#secrets-and-installation-answers) and advanced settings. In the YAML map, write `KEY: value`. An optional `tls` section takes `mode`, `cert`, `key` and `ca`. Paths are relative to the file. Flags override file values. |
| `--secrets FILE` | Supply a decrypted export to [rebuild a VM](#recovery-playbook-appliance). Check the `export: true` requirement for older files. Verify the one-time SSH fingerprint printed by `vm create` before sending secrets. |
| `--registry PREFIX` `--registry-ca FILE` | Install from a mirror (§ A). |
| `--registry-login-file FILE` | The VM's own login to the registry it pulls from (§ A), sent over SSH to the first install. |
| `--tune-profile default\|network` | The VM uses `network` by default. Change it with `sudo ssai-stow install --tune-profile P`. Use `--tune-profile release` to restore the release default. |
| `--no-input` | Ask nothing: flags and defaults decide. |

### Step 2 — Boot the VM

**Check the display adapter before starting the VM.** QXL can prevent shutdown.
The VM can then stop responding during a reboot and fail to complete an update.

| Platform | Display setting |
|---|---|
| TrueNAS | Omit the Display device. |
| Proxmox | Keep the default `std`. |
| VMware | Keep the default adapter. |
| QEMU | Use `virtio-gpu`, `bochs`, `stdvga` or `cirrus`. |
| `virt-install` or virt-manager | Select VirtIO (`--video virtio`). The SPICE default is QXL. |

Follow the instructions printed by `vm create` for [your platform](#c-per-platform-install-recipes).

1. Import the disk.
2. Attach the seed ISO as a CD-ROM. On a cloud platform, supply the user-data file instead.
3. Start the VM. Allow a few minutes for installation.

The VM starts in recovery mode, installs the operating system, resets and boots into the active
system. It uses the container images on the disk, so it needs no image downloads. It then creates
the platform administrator, the organisation and its administrator.

Look above the login prompt on the VM console for the **IPv4 address** and SSH command.
If you chose `--ipv6`, you also see the IPv6 address. This is how you find an address assigned
by DHCP before you sign in.

### Verification

**Save the credentials once provisioning finishes.** Only root can read the file with the initial accounts and passwords.
Retrieve it with `ssh <user>@<vm> sudo cat /usr/local/streamscopeai/credentials.txt`.
Copy the credentials to your secret store before you delete the file.

| # | Check | Pass criteria |
|---|---|---|
| 1 | `ssh <user>@<vm> ssai-stow status` | The OS and application versions match. The channel is shown, all services are `running` and `not finished` is absent. |
| 2 | `ssh <user>@<vm> ssai-stow health` | The result is `ready`. |
| 3 | `ssh <user>@<vm> ssai-stow ps` | All services are running and healthy. |
| 4 | `curl -I https://<console-host>/` | The site redirects to the portal. The certificate is valid. In `internal` mode, trust the local CA first. |
| 5 | Sign in at `https://<console-host>/admin` as the organisation administrator. | You see the dashboard. |

If `health` reports `the boot is still bringing the install up` or
`the health gate has not judged this boot yet`, wait and check again.

| Who signs in | Address |
|---|---|
| Organisation administrator | `https://<console-host>/admin` |
| Platform administrator | `https://<console-host>/system` |
| Users | `https://<console-host>/` |

By default administrators can sign in from any network. To accept them only from your office or VPN, see
[Limit where administrators connect from](#limit-where-administrators-connect-from).

Before you connect a local model server, an internal MCP server or an extension, ask the platform
administrator to allow the destination under **Settings → Egress**. See *Internal-egress posture*
in section E. Continue in the [Admin Guide](ADMIN_GUIDE.md) to add identity providers, model
providers and users.

### Advanced & reference

Use these topics when you manage credentials, certificates or the VM’s boot settings.

#### Secrets & security model

**The idea.** A backup and a secrets export serve different purposes.

**Example.** To recover encrypted provider credentials on a new VM, you need both the
database backup and the original encryption key.

- **The VM generates its own secrets.** On first installation it creates the encryption key, signing
  secret, internal service secret, gateway token and database passwords. Only root can read them on
  the persistent partition. Neither the disk image nor the VM configuration contains them.

- **Access depends on the service.** Only the admin API has all secrets. The gateway gets its token
  and the data encryption key. The console gets the internal credential for sign-in. The TLS front end
  gets the Cloudflare token and reads it only in `dns-cloudflare` mode. You cannot change this
  allocation. None of these three services has the database passwords or signing secret.

- **Never lose `ENCRYPTION_KEY`.** It protects provider credentials in PostgreSQL with
  AES-256-GCM. Without the key a backup was made with, you cannot read its credentials after a restore.
  To replace it, follow [Changing `ENCRYPTION_KEY`](#changing-encryption_key).

- **Export the secrets for disaster recovery.** The VM holds the only copy until you export one:

  ```bash
  ssh <user>@<vm> ssai-stow secrets export --recipient age1… -o - > streamscope-secrets.age
  ```

  Choose 1 to 16 age public keys. Repeat `--recipient` for each. The VM needs no private key. Store
  the export and the private key you need to open it **off the VM**. A replacement VM needs the export
  to read restored data.

  Prefer post-quantum keys (`age-keygen -pq`, prefix `age1pq1…`, age 1.3 or later). Someone who
  saves a classic `age1…` export could decrypt it if a future quantum computer breaks X25519.

  | Recipients | Result |
  |---|---|
  | Classic only | Allowed. `secrets export`, `backup config`, `backup status` and each backup log warn you. |
  | Classic and post-quantum together | Refused. Replace all recipients together. Keep the old private key for earlier exports. |

  **Export again after upgrading to 2026.12.15 or later.** From that release, the export also includes
  installation inputs, TLS mode and the `byo` certificate, key, CA and client CA.
  `install --secrets` restores them. `vm seed --await-secrets --tls byo` waits for an export
  that includes the certificate.

- **Backups use public keys only.** The VM keeps no age private key. Someone who gains access to the
  VM cannot use it to decrypt previous backups. See [Backup and restore](#backup--restore).

#### Rotating `AUTH_SECRET`

**The idea.** Use an overlap period so users can keep working while you change the signing key.

**Example.** A user who signed in before the switch can keep using a valid token while the
admin API accepts both keys.

Only the admin API holds `AUTH_SECRET`. It signs browser and portal sessions, CLI tokens and MCP OAuth
tokens. Gateways use public verification keys, so you have no signing secret to rotate there.

Each token identifies its signing key. During rotation, Streamscope signs with one secret and accepts
a second for verification only. Run these three passes in order. Each restarts the services that read
the secret.

```bash
ssai-stow secrets rotate AUTH_SECRET --stage           # 1. a new secret, accepted but signing nothing yet
ssai-stow secrets rotate AUTH_SECRET                   # 2. swap: new tokens sign with the new secret; old ones still verify
ssai-stow secrets rotate AUTH_SECRET --finish          # 3. retire the old secret
```

| Deployment | How to run each pass |
|---|---|
| VM | Run the commands over SSH. |
| Docker | Add `--dir <dir>`. |
| Kubernetes | Use `ssai-stow k8s secrets rotate AUTH_SECRET …`. Pods restart one at a time. |

The first two passes keep users signed in. Between passes, replicas accept tokens signed with either
secret, even during a rolling restart.

Wait 30 days before `--finish` to let the longest-lived tokens (OAuth refresh tokens) expire. If you
finish earlier, users who still rely on the old secret must sign in again.

**Check when the old secret stops working.** The admin API rejects old browser, portal and CLI
credentials as soon as it restarts after retirement. For MCP OAuth, each gateway must receive the
updated configuration from the admin API. This normally takes a second or two. Check the sync
indicator in the console to confirm that every gateway has updated.

#### Changing `ENCRYPTION_KEY`

**The idea.** This key encrypts every credential that Streamscope stores: provider keys, sign-in secrets, MCP
tokens. For a short time the services hold two keys. During it, everything stored is encrypted again with the
new key, and nobody enters a credential again.

**Example.** A person who knew the key leaves your company. You change the key the same day.

**Before you start**, export the secrets, and keep that file with the backups you already have. A backup made
before the change needs the old key.

```bash
ssai-stow secrets rotate ENCRYPTION_KEY --stage        # 1. a new key: every service can read with it, none writes with it
ssai-stow secrets rotate ENCRYPTION_KEY                # 2. swap: services write with the new key and read with both
#                                                        3. wait until nothing is left (below)
ssai-stow secrets rotate ENCRYPTION_KEY --finish       # 4. remove the old key
```

| Deployment | How to run each command | What your users notice |
|---|---|---|
| VM | Over SSH | Each command restarts the gateway: requests fail for a moment, and one that is running ends. Choose a quiet time. |
| Docker | Add `--dir <dir>` | The same |
| Kubernetes | `ssai-stow k8s secrets rotate ENCRYPTION_KEY …` | Pods restart one at a time, so new requests are answered. A long one can end with its pod. |

**Step 3 is the important one.** After the swap, the admin API encrypts the stored values again, in the background.
Ask it how many are left, with the platform's [operator key](#automating-the-admin-api-operator-key):

```bash
curl -s -H "Authorization: Bearer $OPERATOR_AK" https://ai.example.com/api/v1/admin/global/encryption-key
```

```json
{"step":"swapped","values":{"current":42,"left":0,"unreadable":0}}
```

| Field | Meaning | What to do |
|---|---|---|
| `step` | `staged` after command 1, `swapped` after command 2, `none` when no change is under way | Finish only when it is `swapped`. |
| `left` | Values that still need the old key. Before the swap this is all of them | **Do not finish while it is not 0.** It is counted at each call. A minute is usually enough. |
| `unreadable` | Values that neither key can read. They did not work before the change either | Enter those credentials again. For a product of the session export, open it and save it too. They do not block the change. |
| `current` | Values under the new key | Nothing |

**The installer checks too.** Before command 4 removes the old key, it asks the admin API the same question. If values are
left, or if the API does not answer, it stops and keeps the old key. Wait a minute, then run command 4 again.

**How long to wait before `--finish`.** `left` at 0 is enough for everything that is stored. Some things are kept by
the clients and not by Streamscope. When the old key goes:

| What the client keeps | After `--finish` |
|---|---|
| Results of the web search that the gateway ran, inside an old conversation | The model no longer sees them as tool results |
| An open MCP session | The client opens a new one |
| A sign-in that is under way in the browser | The person starts it again |

Wait some days if your users continue long conversations. If the old key is known to somebody else, do not wait.

**After `--finish`, export the secrets again.** The file from before does not have the new key. Keep it with the
backups that you make from now on, and the old file with the older backups.

**If the old key is known to somebody else**, changing it is not enough:

- They can read the credentials in every copy of the database that they already have. Replace those credentials at your providers.
- A product of the session export that you added before the change keeps the names it gives to people, such as
  `<USER_9f3a01c2b4d5>`. A person who has the old key can find out who is behind one. To get new names, delete the product and add it
  again.

**Good to know**

- Do not go back to an earlier release between the swap and `left` at 0: that release reads with one key only.
- Every gateway must be running and connected before you finish. One that starts later without the admin API
  has no credentials until it reaches it.
- Names in a redacted session export stay the same after the change.

#### Replacing `INTERNAL_SERVICE_SECRET`

**The idea.** Services use this shared credential to authenticate calls within the installation.

**Example.** A replacement changes how the console authenticates to the admin API. Users
with an open session can continue working.

The admin API and console share `INTERNAL_SERVICE_SECRET`. The disk pressure monitor reads it on each
call. No stored data depends on the value, so you can replace it in one step.

```bash
ssai-stow secrets rotate INTERNAL_SERVICE_SECRET        # a new value; the admin API and the console restart with it
```

Confirm when prompted. The installer discards the old value. Use `--yes` to confirm in advance. On
Docker, add `--dir <dir>`. The Kubernetes installer does not replace this secret.

Existing sessions stay open. Retry any sign-in or disk pressure request that fails while the services
restart.

#### TLS modes

**The idea.** Choose a certificate source that your clients trust and your network supports.

**Example.** If your VM is private and you manage DNS in Cloudflare, `dns-cloudflare` can
prove domain ownership without opening ports 80 and 443 to the internet.

On a VM or Docker host, use `--tls` to choose how the built-in TLS front end gets its certificates.
Renewals are automatic. Give each route a separate hostname.

| Route | Serves | Domain input |
|---|---|---|
| `console` | the admin console and the user portal | `ADMIN_DOMAIN` |
| `api` | the admin API (machine-facing: CLI, automation, OAuth) | `API_DOMAIN` |
| `gateway` | the LLM / MCP / A2A gateway | `PROXY_DOMAIN` |
| `metrics-api` | the admin API's Prometheus metrics | `METRICS_API_DOMAIN` |
| `metrics-gateway` | the gateway's Prometheus metrics | `METRICS_GATEWAY_DOMAIN` |

Use `--set` for the individual domain inputs or supply all five names with one option.

`--domains console=admin.example.com,api=api.example.com,gateway=gateway.example.com,metrics-api=metrics-api.example.com,metrics-gateway=metrics-gw.example.com`

Keep the console and API on separate origins. Command-line tools and integrations discover
the API address through the console.

| Mode | Certificate source | Required input |
|---|---|---|
| `acme` | Let's Encrypt, HTTP-01 / TLS-ALPN | ports 80 and 443 reachable from the internet; optional `--set STOWAGE_ACME_EMAIL=ops@example.com` for expiry notices |
| `dns-cloudflare` | Let's Encrypt, DNS-01 through Cloudflare | `STOWAGE_CLOUDFLARE_API_TOKEN` (secret; *Zone → DNS → Edit* on each zone). Works even when 80/443 are not public |
| `byo` | your certificate | `--cert FILE --key FILE` (PEM, covering every domain, unexpired); optional `--ca FILE`, the issuing CA — see CLI trust below. On the VM, `vm create` takes them too and sends them over SSH to the first install (below) |
| `internal` | the front end's own local CA | none — smoke tests and evaluation; browsers warn |
| `none` | plain HTTP on a loopback address | Docker only (§ G) |

**Choose another ACME authority.** Both `acme` and `dns-cloudflare` use Let's Encrypt by default. To
use another public authority or a private one such as step-ca, supply its HTTPS directory with
`--acme-ca URL`. If the host does not trust the directory's TLS certificate, supply its PEM root
with `--acme-ca-root FILE`.

Docker installations and VM installation reruns accept both settings. Subsequent runs keep them. Use
`--acme-ca none` to return to Let's Encrypt. Switching to `byo` or `internal` clears both settings.

**Check for P-256 authorities.** The installer and `ssai-stow status` warn about P-256 CAs in the
chain you serve or supply. In `status --json`, look for `ca_warnings`. The front end continues to
serve traffic even when clients reject the chain.

Windows stops trusting P-256 roots on 2027-02-23. Chrome, Edge and WebView2 reject chains containing a
P-256 CA from 2027-03-15. The Windows `ssai` CLI follows the same trust decision.

| Mode | How to move to P-384 |
|---|---|
| `byo` | Get a certificate from a P-384 CA. |
| ACME | Use `--acme-ca` with a directory that provides a P-384 chain. The Let's Encrypt ECDSA chain uses P-384. |
| `internal` root created before 2026.12.10 | A fresh installation without the old export generates a new root. |

Every HTTPS route sends `Strict-Transport-Security`, except with `internal`, where a pin would make
the self-signed warning impossible to click through. With `byo` and a **private** CA, make sure every
browser trusts that CA before the first visit.

**Change the mode or replace a certificate.** Run the installer again. On the VM, use
`sudo ssai-stow install …` over SSH. For Docker, see [Change
settings](#day-2--change-settings-upgrade-and-roll-back).

```bash
sudo ssai-stow install --tls byo --cert cert.pem --key key.pem [--ca ca.pem]          # move to your own certificate
sudo ssai-stow install --cert new-cert.pem --key new-key.pem                          # renew a byo certificate
sudo ssai-stow install --given - < token.yaml                                           # rotate the Cloudflare token
sudo ssai-stow install --tls dns-cloudflare --given - < token.yaml                     # move to DNS-01
```

To keep the token out of shell history, use `token.yaml`. Set `project: streamscopeai` and put
`STOWAGE_CLOUDFLARE_API_TOKEN: <token>` under `inputs:`. Delete the file after supplying it.

Use `--tls` to switch between `acme`, `dns-cloudflare`, `byo` and `internal`. For a new VM,
`vm create --tls byo --cert FILE --key FILE [--ca FILE]` checks the certificate
before creation. The installer sends it over SSH using the one-time host key. The configuration never
contains the certificate. For a rebuild with `--secrets`, start in another mode and switch to `byo` on
a second run.

**Install the CLI with a private CA.** Publicly trusted `acme` and `dns-cloudflare` certificates need
no extra setup. For a private CA, the CLI installer fetches the root from the API. Verify the subject,
serial number and SHA-256 fingerprint before trusting it. The installer adds the root to the operating
system's trust store on first use.

| Mode | What you need to do |
|---|---|
| `internal` | The installer publishes the local CA automatically. |
| `byo` with a private root | Supply `--ca FILE` to publish the issuing root. Without it, a runner that does not already trust the root cannot install the CLI over TLS. The installer refuses to trust a leaf certificate alone. |

**If a trusted certificate still fails.** New installations use an ECDSA P-384 root named
`streamscopeai Local CA <year> <ID>`. The ID comes from the key. Upgrades and rebuilds with
`--secrets` keep the existing root so members do not need to trust a new one.

Older roots can share the name `Caddy Local Authority - … Root` with another installation,
local development CA or `caddy trust` entry. A client can select the wrong key by name. Firefox
reports `SEC_ERROR_BAD_SIGNATURE`. Windows reports a signature error. You cannot bypass this error.

1. Check **Settings → Privacy & Security → Certificates → View Certificates → Authorities** in Firefox
   or **Trusted Root Certification Authorities** in `certlm.msc` on Windows.
2. Identify the other **Caddy Local Authority** entries before removing them. Removing a trusted root
   can affect other services that use it.
3. Import this installation's root from `https://<api-host>/api/v1/cli/ca`.

Only a fresh installation without `--secrets` gets a newly named root. Every member must trust that
root again.

The local CA has no revocation service. Windows `curl.exe` reports `CRYPT_E_NO_REVOCATION_CHECK` even
with the root installed unless you use `--ssl-no-revoke`. That option disables revocation checks.
Browsers and `ssai` continue to work. For regular browser access, use `byo`, `acme` or
`dns-cloudflare`.

#### First-boot lifecycle

**The idea.** The first boot prepares the operating system and application data in stages.

**Example.** If you supplied a certificate through `vm create`, the VM can start before
the certificate arrives. Installation waits for the SSH delivery.

1. The VM reads the hostname, administrator, SSH key, network settings, allowed SSH sources,
   time zone and installation answers from the seed ISO or cloud user data.
2. The recovery system installs the OS and reboots into the active system. The persistent
   partition expands to fill the remaining disk.

3. The VM loads its bundled images. If `vm create` needs to send inputs over SSH, delivery starts
   the installation. Otherwise the VM uses the saved answers. It generates secrets, starts services
   and provisions accounts. Until this finishes, `ssai-stow status` shows `not finished`. If
   installation fails, it shows the command to retry.
4. At every boot, the health check verifies that Streamscope is ready and running the release bundled with the OS.

The persistent partition keeps the database, gateway buffers, TLS certificates and settings across
reboots and A/B upgrades. The firewall allows SSH from `--ssh-allow` sources and HTTP and HTTPS to the
front end. It drops other traffic.

#### MAC pinning

**The idea.** A stable network adapter address lets DHCP recognise a replacement VM.

**Example.** If DNS points to a reserved IP address, reuse the reservation when rebuilding.

To keep the same IP address when you recreate a VM, assign a fixed MAC address to its network adapter.
Reserve the matching DHCP lease. Otherwise the hypervisor may generate a new MAC and your DNS records
may point to the wrong address.

---

## C. Per-platform install recipes

Use the same disk image for every installation that needs that format. The configuration is
specific to each VM. When you set `--platform`, `vm create` selects the disk format and
configuration file, then prints the steps for your platform.

| `--platform` | Disk | Configuration |
|---|---|---|
| `truenas`, `proxmox`, `libvirt` | `qcow2` (else `raw`) | `<hostname>-seed.iso`, attached as a CD-ROM |
| `vmware` | `ova` | `<hostname>-seed.iso`, attached as a CD-ROM |
| `hyperv` | `vhd` | `<hostname>-seed.iso`, attached as a CD-ROM |
| `azure` | `vhd` | `<hostname>-user-data.yaml`, as custom data |
| `gcp` | `gce` | `<hostname>-user-data.yaml`, as `user-data` metadata |
| `aws` | `raw` | `<hostname>-user-data.yaml`, as user data |

Give the VM UEFI firmware, a VirtIO (or the platform's default) NIC and no QXL display (see Step 2).

### Creating the VM with OpenTofu (TrueNAS and others)

**The idea.** `vm create` prepares the disk and seed. To automate VM creation, use your own OpenTofu
root. Your root owns the state.

**Example.** Copy the matching `examples/guides/<platform>-vm` example from
`norvexlabs/terraform-provider-stowage`. Examples cover TrueNAS, Proxmox VE, libvirt, VMware, AWS,
Azure, Google Cloud and Scaleway. Supply your platform credentials and run `tofu apply`.
**`tofu destroy` removes the resources the root created.**

To see first-boot requirements, run `ssai-stow vm seed --json --platform <platform>` with
the same machine, TLS and answer flags as `vm create`. The result lists the disk, seed and network
adapters. `size` gives minimum and recommended resources. `firewall` lists ports and sources for the
cloud firewall. The `norvexlabs/stowage` provider reads this information through `stowage_vm_seed`,
delivers the waiting inputs over SSH and waits for installation to finish.

**TrueNAS.** The example uses `ssai-stow vm truenas import-image` to write the disk into a zvol
and `vm truenas seed` to upload the ISO. The platform provider does not yet support these steps.
The Stowage provider stops the VM before deleting devices. You can repeat all three operations.

Set `TRUENAS_URL` or the provider's WebSocket URL (`TRUENAS_ENDPOINT`) and `TRUENAS_API_KEY` in the
environment. These commands do not read credentials from files. For a self-signed host, use a CA file
(`TRUENAS_CA_CERT`) or `TRUENAS_INSECURE_SKIP_VERIFY=1`.

**Verify the VM's SSH host key.** Pass one `known_hosts` entry to workstation commands such as
`vm host-key` with `--known-hosts-line LINE`. Use the seed's one-time key until installation
retires it. Then use the VM's own key. Both use ECDSA P-384 (CNSA 1.0).

`vm host-key` prints the P-384 line. In `vm seed --json` and `vm host-key --json`, look
under `host_keys`. The P-384 entry comes first. Each entry has `type`, `public_key`,
`known_hosts_line` and `fingerprint`. Your own `--ssh-key` can also use ECDSA P-384 or RSA-3072.

**Before upgrading a VM pinned to P-256**, switch the pin. Releases from 2026.12.24 no longer serve
that key.

1. If your VM predates 2026.12.10, first upgrade to a release from 2026.12.10 through 2026.12.23.
   Those versions serve P-384.
2. Get `known_hosts_line_p384` from the running release's `vm host-key --json`. Alternatively, run
   `cat /etc/ssh/ssh_host_ecdsa384_key.pub` at the VM console and put the address before the key.
3. Run `ssh-keygen -R <address>`, add the verified P-384 line and then upgrade.

An ed25519 pin still works during the upgrade. Move it to P-384 afterwards.

**Older OpenTofu installations.** VMs created with `vm create --create opentofu` through
2026.11.65 still run and upgrade normally. The current installer ignores the old workstation state at
`~/.local/state/streamscopeai/vms/<hostname>`. That directory's `known_hosts` contains the entry for
`--known-hosts-line`.

To manage the VM in your own root, use `import` blocks with the resource IDs in the example. To remove
the VM, use the original installer's `vm destroy <hostname>`.

### The release's OpenTofu package

**The idea.** A signed package supplies ready-to-use OpenTofu roots for supported platforms.

**Example.** On TrueNAS, use the `truenas/` root to manage the VM, seed and installation together.

For one VM per deployment, use the signed roots published with the release at
`ghcr.io/norvexlabs/streamscopeai-opentofu:v<version>`. Choose the root for your platform.

| Path | What it is |
|---|---|
| `truenas/` | a complete root for TrueNAS SCALE: the VM, its seed and its install (its `slug` letters and digits only, as TrueNAS names the VM after it) |
| `scaleway/`, `esx/` | the same for Scaleway and VMware vSphere; checked offline only, not yet applied on either |
| `modules/streamscopeai/` | the install's settings alone (TLS mode, names, inputs), for a root of your own |
| `stowage-deploy.yaml` | the descriptor a stack tool reads to run the TrueNAS and Scaleway roots |

From 2026.12.88, a release is signed by this project's GitHub release workflow, with no key. Save the
workflow's identity as a separate file for `release_public_key_files`. Use the filename
`release-workflow.json`:

```json
{"kind":"github-workflow","issuer":"https://token.actions.githubusercontent.com","repository":"norvexlabs/streamscopeai","repository_id":1448183327,"owner_id":344650273,"workflow":"release.yml","tag":"v{v}"}
```

Releases up to 2026.12.87 are signed with a key. To create or restore a VM on one of them, use its own
package and save this key too, as `release-2027-p384.pub`:

```text
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEvK8AXBh2xqXJlnvHNmUeSgVfCAfKAOo9
5Kno/lfejm/ypbtybSdEG17LyNNFhzIuLDmURCSRX+faao8KtrnwOnUrIgJT3L7S
9XpmMEenNMwVFJNZpWINcCMaLRzBE8zm
-----END PUBLIC KEY-----
```

Install OpenTofu 1.11 or later on the computer where you run `apply`. TrueNAS and vSphere also need
`xorriso` to build the seed. Install Sigstore's `cosign` and the ORAS tool `oras` to verify the
package.

Check the signature before unpacking the single ZIP layer. Use cosign 3 or later.

```bash
cosign verify \
  --certificate-identity https://github.com/norvexlabs/streamscopeai/.github/workflows/release.yml@refs/tags/v<version> \
  --certificate-github-workflow-ref refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/norvexlabs/streamscopeai-opentofu:v<version>     # prints the digest it verified
oras pull -o package ghcr.io/norvexlabs/streamscopeai-opentofu@sha256:<that digest>
unzip package/*.zip -d streamscopeai-opentofu
```

**Supply the common settings.** Use a release from 2026.12.24 or later. Run
`oras resolve ghcr.io/norvexlabs/streamscopeai-installer:v<version>` to find its digest.
The provider verifies the signature against the file you supply.

| Variable | What to provide |
|---|---|
| `setup_admin_email` | Required platform administrator email. |
| `tls` | Choose `acme`, `dns-cloudflare` or `internal`. |
| `dns_zone` | Creates `<route>.<slug>.<dns_zone>` for `console`, `api`, `gateway`, `metrics-api` and `metrics-gateway`. Alternatively, map routes to hostnames in `domains`. |
| `cloudflare_api_token` | For `dns-cloudflare`, export `TF_VAR_cloudflare_api_token` for every plan. A missing token stops the plan. Other modes ignore it. Keep it out of files. |
| `installers` | `{ streamscopeai = "ghcr.io/norvexlabs/streamscopeai-installer@sha256:…" }` |
| `release_public_key_files` | Supply the workflow identity file above. The package includes no trusted identity or key. |
| `ssh_sources` | Required CIDRs for SSH access. |
| `ssh_key_file` | Private key with its `.pub` file beside it. Defaults to `~/.ssh/id_ed25519`. ECDSA P-384 and RSA-3072 also work. |
| `slug` and `location` | Required VM identifier and destination pool, zone or datastore. |

**Add your platform settings.**

| Platform | Required values |
|---|---|
| TrueNAS | `parent_dataset`, `attach` (bridge), `address`, `gateway` and `dns` |
| Scaleway | `instance_type` and either `image_id` or `bucket`. The release publishes no Scaleway image. |
| vSphere | `datacenter`, `esxi_host`, `network`, `address`, `gateway` and `dns` |

**Optional settings.** Omit `tenant_name`, `tenant_slug`, `tenant_admin_email`, `acme_email`,
`metrics_allow` or `inputs` to use release defaults. Use `inputs` for additional settings. The release
generates its secrets. The SSH `user` defaults to `ops`.

| Task | Setting |
|---|---|
| Configure `backup` | Supply age public keys in `recipients`. The optional `destination`, `keep_local`, `retention_days`, `schedule` and `profile` follow `ssai-stow backup`. |
| Use a remote destination | Supply `backup_rclone_config` through `TF_VAR_backup_rclone_config`. Increment `backup_rclone_config_version` after changing it. |
| Rotate a generated secret | Map its name to a number in `secret_rotations`. Increase that number to rotate it. |

**Export credentials in the environment** wherever you run OpenTofu. The roots do not read platform
accounts from a file.

| Platform | Variables |
|---|---|
| TrueNAS | `TRUENAS_ENDPOINT` and `TRUENAS_API_KEY`. For self-signed hosts, set `insecure = true` and supply `TRUENAS_INSECURE_SKIP_VERIFY=1` or `TRUENAS_CA_CERT` for the stop before destruction. |
| Scaleway | `SCW_ACCESS_KEY` and `SCW_SECRET_KEY` |
| vSphere | `VSPHERE_SERVER`, `VSPHERE_USER` and `VSPHERE_PASSWORD`. Use `VSPHERE_ALLOW_UNVERIFIED_SSL` for a self-signed certificate. Every plan reads the VM's power state from vCenter. |

**Encrypt the state before the first apply.** It contains the one-time SSH host key and all inputs.
Use `TF_ENCRYPTION` to enforce OpenTofu encryption for both state and plan.

Each root declares an empty `backend "s3" {}`. Configure it with `tofu init -backend-config=…`
or select a different backend in `backend_override.tf` beside the root.

**Install the Stowage provider.** The roots use `norvexlabs/stowage` 0.22.0. It is not yet available
from a public OpenTofu registry.

1. From the `norvexlabs/terraform-provider-stowage` GitHub release v0.22.0, download your platform's
   ZIP, `terraform-provider-stowage_0.22.0_SHA256SUMS` and its `.sig`.
2. Check the signature with `keys/norvexlabs-gpg-public.asc` from that repository. Verify the
   fingerprint `686D 3351 040F 9F44 63D9 D3AC 0C70 5E9B AA4F 4981`.
3. Check the ZIP with `sha256sum --ignore-missing -c` or
   `shasum -a 256 --ignore-missing -c` on macOS.
4. Extract it into
   `~/.terraform.d/plugins/registry.opentofu.org/norvexlabs/stowage/0.22.0/<os>_<arch>/`.

Each root's `.terraform.lock.hcl` includes checksums for Linux and macOS on amd64 and arm64.

**Move a TrueNAS VM to this package.** Update the root first. Apply the first plan **without a restore
or removal**. It records the new stop operation without running it. The VM stays up. Until this step
finishes, TrueNAS will refuse to delete the running VM's devices.

Do not use a root from 2026.12.21 or earlier with an `installers` digest from 2026.12.23 or later to
create or restore a VM. The next destroy or restore will fail with the VM still running. If you
already used that combination, update the root and apply the first plan separately before retrying.

**Plan the move to 2026.12.24 or later.**

1. Move the root to this package before upgrading the VM. The older provider cannot read the upgraded
   VM's status. On the next apply with a change, the root automatically switches its SSH pin from
   ed25519 to P-384.
2. Set `release_version = "<version>"` and apply. The installer upgrades in place. Changing the
   digest in `installers` only affects creation or a later restore.
3. Take a new backup on the upgraded version. You can restore only to the release that created the
   backup. This package creates or restores VMs from 2026.12.24 onwards. If you lost a VM on an
   earlier release, use that release's package and the keys in its Operator Guide.

From 2026.12.24, `release_version`, `ssai-stow upgrade --version` and `audit --version` cannot
select older releases signed with the retired P-256 key. The VM's own `rollback` still works.

**Plan the move to 2026.12.88 or later.** Upgrade the VM to 2026.12.87 first: an earlier version
refuses a release that the workflow alone signed. Then move the root to this package, install the
Stowage provider 0.22.0, and give `release_public_key_files` the workflow identity file. With
stowage-deploy, use 0.10.0 or later and name that file in `RELEASE_PUBLIC_KEY_FILES`.

**Send a token.** Set `secret_inputs_version` to `1` at creation. Increase it after rotating the token
to send the new value.

**Remove the VM.** By default, `deletion_protection` blocks destruction. Only when you intend to
delete the VM, set it to `false` and apply before `tofu destroy`.

By default (`plan_dry_run = false`), the plan does not contact the VM. The installer can still
refuse an upgrade during apply. Set `plan_dry_run = true` to check the upgrade over SSH during
planning.

To reuse these settings in your own root, pin the module by digest with
`source = "oci://ghcr.io/norvexlabs/streamscopeai-opentofu//modules/streamscopeai?digest=sha256:…"`.
It creates no resources. Pass `tls`, `domains`, `inputs` and the ephemeral `secret_inputs` to your VM
installation.

**vSphere has only been checked offline.** The package has not been applied to a live vCenter. Power
control uses the vCenter API (7.0 Update 2 or later) regardless of the VM release.

`power = "off"` shuts down the guest and preserves its disk. An apply that refreshes state
restores the configured power setting, including the first apply after migration. This can reverse
manual changes in vCenter. Change a VM while it runs. If you change it while off, the apply starts it
and shuts it down again.

The root uses the module's default shutdown timeout. See the package's vSphere `modules/vm/README.md`
for privileges and the ESXi host port.

### Other hypervisors and clouds

Import `streamscope-<version>.<format>` as the boot disk. Attach the seed ISO as a CD-ROM for first
boot or supply the cloud user-data file. Use the filenames printed by `vm create`, then start the
VM.

On VMware, import the OVA first. It includes UEFI firmware and hardware settings. Then add the CD-ROM.
With `virt-install`, pass `--video virtio` to avoid the QXL default.

---

## D. Day-2 operations

This section covers the VM appliance. For other installations, see
[Kubernetes operations](#day-2--upgrade--rollback) or [Docker operations](#day-2--change-settings-upgrade-and-roll-back).

Sign in over SSH as the administrator you created with `vm create`. Use `ssai-stow` to manage
the VM. Run `install` with `sudo`. You can also use the **Appliance** page in the console.

### Updates & rollback

As a super-admin, open **Platform → Appliance** to check versions, services and storage.
The console tells you when a new release is available. You can read the release notes,
follow an upgrade, roll back, restart or shut down the VM. You can also change network
and backup settings here. Only the VM appliance has this page.

If the console is unavailable, use SSH. An update switches the operating system and applications
together in one atomic A/B operation.

**Before upgrading**, read every changelog between the current and target releases. Check **BREAKING**
entries for removed inputs, lists to populate and changed addresses. `upgrade` selects the latest
release unless you give `--version V`.

**Check these two changelog warnings before you switch versions.**

| Change | Effect and action |
|---|---|
| Session token format | Rolling back signs everyone out. The older version cannot read the new tokens. Ask users to sign in again. |
| Gateway audit buffer format | Keep the console running and check the platform **Overview** for buffered records before upgrading. Wait for the buffer to empty. |

On VM and Docker, records still waiting at the format change, including records buffered during the
upgrade, remain on the gateway disk. Only a rollback or automatic fallback delivers them. The gateway
reappears as a new instance in the console. On Kubernetes, each rollout replaces the gateway pod's
temporary buffer storage. See [Kubernetes operations](#day-2--upgrade--rollback).

Choose the command for your task. Upgrade and rollback are separate operations.

```bash
ssh <user>@<vm> ssai-stow updates                       # is a newer release out? with its changelog
ssh -t <user>@<vm> ssai-stow upgrade                    # show it, confirm, back up, write, reboot
ssh -t <user>@<vm> ssai-stow rollback                   # back to the release the last upgrade replaced
```

1. Preview the checks with `upgrade --dry-run` or `rollback --dry-run`. These print the plan
   without changing anything. Exit code 3 means the installer refused the operation. If another job is
   running, a reboot is pending or the boot check is incomplete, wait as instructed.
2. Review the release and changelog. Confirm when prompted. Without a terminal, supply `--yes`.
3. The appliance takes a backup if configured and writes the new system to the passive slot while
   services continue running. Only SSH allows `--skip-backup`. The console always takes the configured
   backup.
4. Allow for downtime during reboot. The installer schedules it after 30 seconds and exits. With
   `--no-reboot`, the new release takes effect on the next reboot. During startup the appliance dumps
   the database before applying migrations.
5. Check `ssai-stow status` and `ssai-stow events` after the reboot.

**Check the first boot.** The appliance has 10 minutes to start the selected release and become ready.
If the check fails and rollback is safe, the VM reboots into the previous system. Run `status` to see
the failed boot and reason. The VM keeps the diagnostics and `updates` stops offering the failed
release.

**If the database changed**, `rollback` first checks whether the previous release can use it. Older
releases can ignore unfamiliar changes unless the changelog identifies an incompatible migration. When you upgrade
again, a setting that an administrator changed after the rollback can have its earlier value: the changelog says which.

If the check fails, the refusal names the reason and the database dump taken before the upgrade. The VM keeps the last three
dumps, [encrypted to your backup recipients](#backups) when you have set some. To go
back, you need the [pre-upgrade backup](#backup--restore). The automatic boot check uses the same
rule. It leaves the new system running and `status` shows
`kept on this system, as going back is refused: …`.

The appliance runs one upgrade, rollback, backup, restore or secret rotation at a time. Jobs continue
if SSH disconnects. Use `ssai-stow events [--follow]` to see jobs, reboots and boot check results.

### Automating the admin API (operator key)

Use an **operator key** for scripts that create tenants, add providers or configure OIDC. This
long-lived admin automation key (`ak-…`) belongs to a service account in the system tenant and has
**operator** scope. It works the same way on every deployment.

Look for `OPERATOR_AK` in `credentials.txt` on VM or Docker, or in the Kubernetes Secret
`<release>-stowage-provision`. If you need a new key, follow these steps once.

1. Sign in to the admin API as the platform administrator to obtain a session token.
2. In the system tenant, open **Auth → Service accounts** and create a service account.
   Use **Keys** or the admin API to issue it an `ak-…` key with **operator** scope.
3. Save the key in your secret store. Discard the personal session token.

Send `Authorization: Bearer ak-…` with each request. The key identifies its tenant. You can omit
the tenant header and keep personal passwords out of your automation. The admin audit log attributes
each action to the key.

If a key leaks, revoke it and issue a replacement. For scripts that manage only one tenant, use a
tenant key with read-only or admin scope instead.

### Backup & restore

Back up PostgreSQL so you can recover your data if you lose the VM. The appliance can
rebuild its certificates, gateway buffers, container images and initial configuration.

For an off-host backup, `pg_dump` streams the database to age for encryption.
rclone uploads the encrypted stream without writing a backup to the VM disk. You can also
[keep backups on the appliance](#backups-kept-on-the-appliance) and copy them over SSH.

In `acme` and `dns-cloudflare` modes, backups also include the ACME account and certificates
from the TLS front end. A rebuilt VM can reuse them (scenario 6). Backups from before
2026.11.93 require a new certificate request. Keep the Let's Encrypt limit of five duplicate
certificates a week in mind when rebuilding.

**Plan for a single-node failure.** The appliance has no database standby or automatic failover. If
you lose the VM or database, follow [recovery scenario 6](#recovery-playbook-appliance). Your backup
interval determines how much recent data you could lose (RPO). A restore drill measures how long
recovery takes against your recovery time objective (RTO).

During a database outage the gateway continues serving traffic it already knows. It saves audit
records on disk until the database returns. If you need to survive a node failure, use [Kubernetes
with managed PostgreSQL or CloudNativePG](#backups-ha-and-scaling).

| Profile | Contents | Can you restore it? |
|---|---|---|
| `full` | Every table and row | Yes |
| `config` | Table structures, tenants, users, keys, providers, routes and policies. Excludes audit, session and conversation rows to keep frequent exports small. | No |

**Set up storage over SSH.** The appliance runs rclone as root. Its configuration can specify programs
to run, so only an SSH operator can supply the file with `backup config --rclone-config`. The
console cannot save or test an uploaded file.

After setup, a super-admin can open **Appliance → Backup** to change the schedule and the profile.
**Test** checks saved or proposed settings against the destination without saving changes. **Run now**
starts a backup. `ssai-stow events` records console changes.

You decide what else the console may change. Run one of these over SSH, as
`ssh <user>@<vm> ssai-stow backup config <option>`:

| Option | The console may change |
|---|---|
| none (the default) | The schedule and the profile |
| `--open` | Also the destination, the encryption keys and the retention. A wrong value there can lose your backups. `--close` takes it back. |
| `--lock` | Nothing. It still shows and tests the saved settings and runs backups. `--unlock` takes it back. |

If you [keep the backups on the appliance](#backups-kept-on-the-appliance), each new backup deletes the
oldest one. The console then changes only the profile, and starts a backup only with `--open` and without
`--lock`.

Run `rclone config` on your workstation to create `rclone.conf`. You can use any [rclone
backend](https://rclone.org/docs/), including S3, MinIO, Backblaze B2, Wasabi, SFTP and pCloud. Each
`[section]` defines a remote. Use its name in `--destination <remote>:<bucket>/<path>`. Here is an
S3-compatible example.

```ini
[backup]
type = s3
provider = Wasabi
access_key_id = <key>
secret_access_key = <secret>
endpoint = s3.us-west-1.wasabisys.com
```

Over SSH:

```bash
age-keygen -pq -o backup.key           # on your workstation; the private key never goes to the VM
age-keygen -y backup.key               # → age1pq1…, the recipient

ssh <user>@<vm> ssai-stow backup config --destination backup:my-bucket/streamscope \
    --rclone-config - --recipient age1… [--retention-days 30] [--schedule '*-*-* 03:00:00 UTC'] \
    [--profile full] < rclone.conf
ssh <user>@<vm> ssai-stow backup verify                 # write a probe file to the destination
ssh <user>@<vm> ssai-stow backup run                    # back up now, and wait for it
ssh <user>@<vm> ssai-stow backup status                 # the settings, the next and the last backup
ssh <user>@<vm> ssai-stow backup list                   # the destination's backups
```

By default, backups run daily within a 15-minute window at 03:00 UTC. If the VM was off, the missed
backup runs when it returns. Retention defaults to 30 days. Set it to `0` to keep all backups.

Supply 1 to 16 age public keys with `--recipient`. Any corresponding private key can decrypt the
backup. Test without saving with
`backup verify --destination … --rclone-config … --recipient …`. Backup names follow
`streamscopeai-<profile>-<UTC time>-<version>-r<revision>.pgdump.age`.

**Protect the backup bucket.** The appliance stores destination credentials. Use versioning
or immutable storage such as S3 Object Lock or B2 lifecycle rules. Give the backup key write
access without delete access. Keep a copy of the destination credentials off the VM with the
age key and secrets export so you can rebuild after losing the host.

**Check the source of the backup.** Before stopping services, the installer checks each object against
the SHA-256 digest recorded at upload. A mismatch stops the restore. Write access to the bucket alone
cannot replace a recorded backup.

A replacement VM or drill VM has no record of the original upload. From 2026.12.52, each backup also
has a **seal**, a small file beside it (`<backup>.seal.age`). The key of the seal is in your secrets
export. A VM created from that export checks the seal and accepts the backup, or refuses one that was
changed. **After you upgrade to 2026.12.52, take a new secrets export and a new backup**: an older export
has no such key, and an older backup has no seal.

Without a seal, the installer refuses the backup and mentions `--unrecorded`. **Use this flag only for a backup you know you created.** It bypasses
that check and the dump runs with database owner privileges.

**Before restoring**, check that you have a `full` backup from the installed release. A successful
restore replaces the current database. The example reads the private key from standard input, so
`--yes` confirms the replacement without prompting.

```bash
ssh <user>@<vm> ssai-stow restore <object> --identity - --yes < backup.key
```

Restore before upgrading, or roll back to the original release first. A `config` backup cannot be
restored because it omits rows.

During restore, only the database service stays up. The installer loads the backup into a separate
database and swaps databases only after a successful load. If loading fails, the original stays
intact. The services then restart and provisioning runs against the restored data.

#### Backups kept on the appliance

**The idea.** Your backup server can collect encrypted files over SSH.

**Example.** If the VM cannot contact your storage provider, schedule a transfer from a
host that can reach both. Keep a copy outside the VM.

If the VM cannot reach your backup store or you want to keep storage credentials off the VM, save
encrypted backups locally. Pull them over SSH into your own storage.

```bash
ssh <user>@<vm> ssai-stow backup config --keep-local 7 --recipient age1…   # no destination: the latest 7 stay on the VM
ssh <user>@<vm> ssai-stow backup list                                       # the ones kept, marked local
ssh <user>@<vm> ssai-stow backup export <object> -o - > backup.tar          # stream one out
ssh <user>@<vm> ssai-stow backup run --output - --recipient age1… > now.tar  # or take one now and stream it out, no settings needed
ssh <user>@<vm> ssai-stow restore <object> --identity - --yes < backup.key   # restore one the VM keeps, in place
scp backup.tar <user>@<vm>: && ssh <user>@<vm> ssai-stow restore --input backup.tar --identity - --yes < backup.key && ssh <user>@<vm> rm backup.tar   # or give one back from your store
```

**Allow enough disk space.** Local backups share the data partition with audit and session history.
[Disk pressure](#disk-pressure) shortens history for every organisation without freeing space occupied
by backups.

- `--keep-local` keeps the latest 1 to 100 backups per profile, including scheduled and pre-upgrade
  backups. Each uses your age public keys. The console's **Test** has no remote destination to check, and
  its **Run now** needs `backup config --open`, because a new backup deletes the oldest.
- Each download is a tar archive of one backup's encrypted objects. With `--json`, standard error
  gives the name and SHA-256 digest so your script can verify its copy.
- `restore --input` rejects incomplete archives and releases that differ from the installed version.
  An archive from another installation is accepted by its seal, if this VM was created from the other
  one's secrets export. One taken before 2026.12.52 requires `--unrecorded`. Allow space for the uploaded archive
  and the copy that restore loads. Remove the archive afterwards.
- Before switching to a remote destination, copy the local backups you need. Existing files remain on
  disk and appear as local. `ssai-stow` does not remove them.

**Test recovery monthly.**

1. Build a temporary VM from the secrets export using [scenario 6](#recovery-playbook-appliance).
2. Restore the latest full backup. The test VM accepts it by its seal. A backup taken before
   2026.12.52 needs `--unrecorded`.
3. **Immediately run `ssai-stow backup config --remove` on the test VM.** Otherwise it can send
   scheduled backups to production storage.
4. Verify the restored system and delete the test VM. Record the elapsed recovery time and backup
   interval to check your RTO and RPO.

### Disk pressure

Run `ssai-stow status` to see current disk use and the last retention request.
The appliance checks the data partition every 10 minutes.

| Space used | What the appliance asks the admin API to do |
|---|---|
| 75% | Keep 15 days of history, or keep the current period if it is shorter. |
| 90% | Reduce retention to the minimum of 7 days. |

The login screen shows a warning until usage falls below the threshold. History is stored in
weekly blocks, so it can take a week to free space. If usage keeps rising, expand the disk
in your hypervisor or shorten retention in the console.

### Recovery playbook (appliance)

Find the symptom that matches your VM. The scenarios progress from an unsuccessful update to a
complete rebuild.

1. **An update broke the VM.** Check `ssai-stow status` for the failed boot, cause and diagnostic
   location. The [health check](#updates--rollback) normally falls back within 10 minutes. If it did
   not, check database compatibility before using `ssai-stow rollback`.

   If the previous release cannot use the migrated database, the VM stays on the new release. Read the
   reason in `status`. Recovery requires the backup from before the upgrade.
2. **Migration failed at boot.** Read `ssai-stow logs admin-api`. The admin API reports
   HTTP 503 with `error.code` set to `migration_failed`. The public URLs remain unavailable.
   Wait for the boot check to finish. Until then, `ssai-stow health` reports startup progress
   and the appliance refuses recovery commands.

   Each migration file runs in its own transaction. The failed file rolls back, but earlier
   files may already have changed the database. Check `ssai-stow status` and the release notes.
   If the appliance has not already fallen back, run `ssai-stow rollback --dry-run`.

   | Result | What to do |
   |---|---|
   | The previous release can use the database | Run `ssai-stow rollback` or install a corrected release. |
   | An earlier migration prevents rollback | Install a corrected release or recover from the verified pre-upgrade backup on its original release. Do not force a rollback. |

   Use `reset-db` only as a last resort with a verified off-VM backup. The dump contains
   the schema and migration history. Restore it on the release that created it.

3. **The front end cannot get a certificate.** For `dns-cloudflare`, check that the token has *Zone →
   DNS → Edit* on the zone. Replace it with
   `sudo ssai-stow install --given - < token.yaml` (see [TLS modes](#tls-modes)). For
   `acme`, check that DNS points to the VM and ports 80 and 443 reach it. Let's Encrypt retries at
   increasing intervals.
4. **Lost SSH.** If you lose the key or exclude your address, there is no password fallback. Rebuild
   from the secrets export and latest backup (scenario 6). To prevent this, keep a second
   administrator key safe and [update allowed sources](#changing-the-ssh-sources) before changing
   addresses.
5. **`ssai-stow` cannot reach the appliance daemon.** Restart the VM from your hypervisor. The data,
   settings and certificates survive. Startup finishes any job interrupted by the reboot.
6. **VM destroyed.** Create the replacement with the **exported secrets** so it can decrypt the
   restored credentials and keys. `vm create` will not overwrite a seed. Use another directory,
   specify `--out` or move the previous seed.

   The replacement VM accepts a backup by its seal. A backup or an export taken before 2026.12.52 has
   none: verify the backup source, then add `--unrecorded` to `restore`. See [Backup and restore](#backup--restore).

   **Check the export version.** From 2026.11.89, the installer waits for restored data only when
   `export: true` appears beside `project:` at the top level.

   - If rebuilding on 2026.11.89 or later with an older export, add `export: true` to the decrypted
     `secrets.yaml` before installation. Export again after recovery.
   - If rebuilding on a release before 2026.11.89, use its original export unchanged. It rejects the
     new line.

   Without the marker on newer releases, the installer treats the file as a fresh setup. It rejects
   export-only values such as provisioned accounts or the `internal` CA. **Do not remove those
   values.** Without them, the installer provisions an empty database and backs it up immediately.

   ```bash
   age --decrypt -i secrets.key streamscope-secrets.age > secrets.yaml
   # with 2026.11.89 or later and an export taken before it: add the line `export: true` (see below)
   # the backup's release: v<version>, or v<version>-r<N> for a revision N of 2 or more
   docker run --rm ghcr.io/norvexlabs/streamscopeai-installer:v<version> > streamscopeai.sh
   env STOWAGE_PINNED=1 sh streamscopeai.sh vm create --secrets secrets.yaml …   # same release as the backup; not --tls byo
   ssh <user>@<vm> sudo ssai-stow install --given - < byo.yaml   # if it served byo: project, tls of cert and key as PEM (§ D)
   ssh <user>@<vm> ssai-stow backup config --destination … --rclone-config - --recipient age1… < rclone.conf
   ssh <user>@<vm> ssai-stow backup list
   ssh <user>@<vm> ssai-stow restore <object> --identity - --yes < backup.key   # the lost VM's backup; before 2026.12.52 add --unrecorded
   ```

   **Check `status` for `awaiting its data`.** The replacement skips provisioning and both
   scheduled and pre-upgrade backups until restore completes. In `acme` and `dns-cloudflare` modes the
   front end also waits for restored certificates. Its routes are unavailable. `ssai-stow provision`
   ends this wait without the certificates.

   If the old VM kept local backups, use your off-VM copy. Run `scp backup.tar <user>@<vm>:`, then
   `ssh <user>@<vm> ssai-stow restore --input backup.tar --identity - --yes < backup.key`
   (add `--unrecorded` only for a backup or an export taken before 2026.12.52).
   This keeps the private key off the VM. Remove `backup.tar` afterwards.

   Restore and verify before changing DNS. Without both a backup and the secrets export, you must
   provision again from scratch and lose the audit history.

### `ssai-stow` reference

On the VM (over SSH):

| Command | Does |
|---|---|
| `ssai-stow --version` | The release this installer carries, and the Stowage release that built it |
| `ssai-stow describe [--json]` | What that release offers, read with no install: its default registry and its routes |
| `ssai-stow status [--json]` | Check the release, channel, installation state, route URLs, advanced settings, active system (active, passive or recovery), last failed boot, disk pressure and services. `--json` includes all recorded settings. |
| `ssai-stow health [--json]` | Check readiness from inside the VM even if public URLs are unreachable. During startup it reports which boot check is still pending. |
| `ssai-stow ps [--json]` | Check service health. For a stopped service, this and `status` show the exit code, signal, memory limit and whether exceeding it stopped the service. |
| `ssai-stow logs <service> [--tail N]` | A service's last lines (default 200, at most 5000) |
| `ssai-stow restart \| stop \| start <service>` | One service |
| `ssai-stow events [--after N] [--follow]` | The appliance's journal: jobs, reboots, boots, the health gate's verdicts, the backup settings the console changed |
| `ssai-stow updates [--channel C] [--version V]` | A newer release, with its changelog |
| `ssai-stow upgrade [--yes] [--channel C] [--version V] [--no-reboot] [--skip-backup] [--set KEY=VALUE]…` | Back up, write the passive slot, reboot into it after 30 s; `--set` (or `--answers`) gives an input the new release adds, which its changelog names |
| `ssai-stow rollback [--yes]` | Reboot into the passive system: back to the release the last upgrade replaced |
| `ssai-stow reboot \| shutdown [--drain-secs N]` | Drain (default 30 s, at most 600), then reboot / power off |
| `ssai-stow backup config \| run \| status \| list \| verify \| export` | [Manage backups](#backup--restore). Use `backup config --open`, `--close`, `--lock` or `--unlock` to control console edits. For [local backups](#backups-kept-on-the-appliance), use `--keep-local N`, `backup run --output` and `backup export`. |
| `ssai-stow restore <object> [--identity FILE\|-] [--yes] [--unrecorded]` | Load a backup into the database; `--unrecorded` loads one that neither this install's record nor its seal proves (see *Backup & restore*) |
| `ssai-stow restore --input FILE --identity FILE\|- [--yes] [--unrecorded]` | Restore an archive from `backup export` or `backup run --output`. To read it from standard input, combine `--input -` with `--identity FILE` and `--yes`. Use `--yes` whenever standard input is not a terminal. |
| `sudo ssai-stow registry-login FILE\|- \| --remove` | Record or remove the VM's own registry login (§ A) |
| `ssai-stow secrets export --recipient age1… [-o FILE\|-]` | The install's secrets, encrypted, for disaster recovery |
| `ssai-stow secrets rotate AUTH_SECRET [--stage \| --finish]` | Rotate the signing secret (see *Rotating `AUTH_SECRET`*) |
| `ssai-stow secrets rotate ENCRYPTION_KEY [--stage \| --finish]` | Change the key of the stored credentials (see *Changing `ENCRYPTION_KEY`*) |
| `ssai-stow secrets rotate INTERNAL_SERVICE_SECRET [--yes]` | Replace the internal service secret in one pass (see *Replacing `INTERNAL_SERVICE_SECRET`*) |
| `ssai-stow network [set \| confirm \| revert \| reset]` | The network settings (see below) |
| `ssai-stow ssh-allow [set CIDR,… \| confirm \| revert]` | The sources SSH accepts (see *Changing the SSH sources*) |
| `ssai-stow provision [--set KEY=VALUE]…` | Run provisioning again (idempotent); `--set` corrects a password or a key it recorded (§ E). An input such as `TENANT_NAME` is changed with `sudo ssai-stow install --set KEY=VALUE` |
| `sudo ssai-stow install [--set KEY=VALUE]… [--tls …] [--domains …] [--cert … --key …]` | Change the install's settings (see below); on a VM without an install, make it |
| `sudo ssai-stow install --given FILE\|-` | Read YAML from a file or standard input to keep secrets out of command history. Supply `project: streamscopeai`, `inputs` as `KEY: value` and `tls` with PEM `cert`, `key` and `ca`. This delivers the `.given` file from `vm create`. Docker accepts it too. Omit `tls` for `k8s install` and `k8s upgrade`. |
| `ssai-stow reset-db [--yes] [--no-provision]` | **Deletes the database and gateway buffers.** Keeps certificates. A fresh setup generates new passwords unless you skip provisioning. |

`--yes` skips a confirmation and is required without a terminal.

### Changing the install settings

To change an installation answer, domain, TLS mode or [advanced setting](#e-settings--environment-reference),
run `install` again over SSH. Each example changes one setting.

```bash
ssh -t <user>@<vm> sudo ssai-stow install --set API_DOCS_PUBLIC=false
ssh -t <user>@<vm> sudo ssai-stow install --set METRICS_ALLOW=10.0.0.0/8
ssh -t <user>@<vm> sudo ssai-stow install --domains console=admin.new.example.com
```

The installer logs each change, starts the services again and runs provisioning.
It changes only the settings you supply. To restore a default, pass an empty value
such as `--set RUST_LOG=`. Check the result with `ssai-stow status`.

Running the installer again leaves [network settings](#changing-the-network-settings)
and [backups](#backup--restore) unchanged.

### Changing the network settings

You can change the IP address, gateway and DNS servers you chose during `vm create`.
Open **Platform → Appliance → Network** or use SSH.

**Reconnect to the new address to confirm the change.** Changing the address disconnects your session. Use
the console banner or `ssai-stow network confirm` within 90 seconds. You can set `--revert-secs`
from 30 to 3600 seconds.

If you cannot reconnect, wait. The appliance restores the old settings even if it restarts or reboots
during the confirmation window. Use `ssai-stow network revert` for an immediate reversal. DNS-only
changes take effect without confirmation. `--no-revert` disables automatic recovery for any change and
can leave you without access.

```bash
ssh <user>@<vm> ssai-stow network                              # what it is now, and what set it
ssh <user>@<vm> ssai-stow network set --mode static \
      --address 192.168.1.50/24 --gateway 192.168.1.1 --dns 192.168.1.1,1.1.1.1
ssh <user>@<vm> ssai-stow network confirm                      # keep it (see below)
```

| Task | Settings |
|---|---|
| Return to automatic addressing | `--mode dhcp` |
| Set IPv4 addresses | `--address` and `--gateway` |
| Enable IPv6 | `--ipv6` enables router advertisements in either mode and DHCPv6 in DHCP mode. Optionally add `--address6 A/P` and `--gateway6 G`. |
| Choose DNS servers | `--dns` accepts up to four servers. It replaces DHCP resolvers. IPv6 servers require `--ipv6`. |

Without `--ipv6` the appliance has no IPv6 connectivity. Check addresses and routes for both protocols
with `ssai-stow network`.

The appliance rejects invalid settings before applying them. Check for a gateway outside the subnet, a
network or broadcast address, or a loopback or link-local address. If the new address or default route
does not appear on the interface within 10 seconds, the appliance restores the previous settings and
reports the failure.

These settings override the values from `vm create` and survive reboots and upgrades.
To return to the original configuration, use `ssai-stow network reset` or **Reset to install
settings** in the console. Confirm the reset within the same time limit. If you lose access,
the VM returns to the previous settings.

After you change the address, update the DNS records for the appliance's hostnames.
If you use `--tls acme`, make sure the new address is reachable before the next renewal.

### Changing the SSH sources

Use SSH to change which addresses can connect to the VM. The console has no control for
this setting. You first choose these addresses with `vm create --ssh-allow`.

**Before you run `set`**, include every source you want to keep. The command replaces the
whole list. Keep your current session open and confirm from a new connection within
90 seconds by default. Otherwise the VM undoes the change.

```bash
ssh <user>@<vm> ssai-stow ssh-allow                                  # what they are, and what set them
ssh <user>@<vm> ssai-stow ssh-allow set 203.0.113.0/24,2001:db8::/48  # replace them
ssh -S none <user>@<vm> ssai-stow ssh-allow confirm                  # keep it, over a NEW connection
```

Give each source a network prefix. The pair `0.0.0.0/0,::/0` allows every source.

- **Confirm access.** Connect from the address you plan to use. The original session stays
  open even if the new list blocks you. Use `-S none` so SSH tests a fresh connection.
- **Change the time limit.** Set `--revert-secs` to a value from 30 to 3600 seconds.
  The automatic reversal still applies if the service restarts or the VM reboots during that time.
- **Undo the change immediately.** Run `ssai-stow ssh-allow revert`.

A confirmed list takes precedence over `vm create --ssh-allow` and survives reboots and
upgrades. If you roll back to a release before 2026.11.93, the VM uses the original list again.

To move to an address you do not have yet, set the old and the new together,
confirm from the new, then set the new alone.

### Duplicate an install (clone)

To create a separate instance, reuse the disk image and run `vm create` with a different hostname,
domains and answers. Each instance has its own new database and secrets. Instances do not share or
replicate data.

---

## E. Settings & environment reference

Choose where to change a setting by checking who it affects and when it takes effect.

| What you want to change | Where to change it | When it takes effect |
|---|---|---|
| One tenant's retention, content logging, rate limits, web search or feature switches | Admin console ([Admin Guide](ADMIN_GUIDE.md)) | Immediately |
| Gateway and edge process settings (about 80 options) | **Settings → System** as a super-admin | Next restart |

Some settings are read only at startup and cannot be changed in the console. For those you can
customise, use the installer's **advanced settings**. The installer uses defaults unless you
supply a value.

| Deployment | How to set an advanced option |
|---|---|
| VM | `ssh -t <user>@<vm> sudo ssai-stow install --set KEY=value` (or `vm create --set` at install) |
| Docker | `<dir>/ssai-stow --dir <dir> --set KEY=value` (or `--set` on the first install) |
| Kubernetes | the chart value named under each setting below, in your `--values` file |

On VM and Docker, run `status` to see active values. Supply an empty value to reset a setting to its
default.

| What you control | Advanced settings |
|---|---|
| Authentication | `AUTH_MODE`, `FORWARD_AUTH_ADDRESS`, `FORWARD_AUTH_URI`, `AUTHELIA_LOGOUT_URL` |
| Identity and tenant selection | `HEADER_AUTH_TRUSTED_PROXY`, `HEADER_AUTH_TENANT_SLUG`, `HEADER_AUTH_TRUST_TENANT_HEADER`, `ALLOW_OIDC_CLAIM_EXCHANGE` |
| Where administrators connect from | `ADMIN_ALLOW`, `SYSTEM_ALLOW` (see [Limit where administrators connect from](#limit-where-administrators-connect-from)) |
| Secret stores | `SECRET_STORES` and `SECRET_STORE_SIGN_IN`, two files given with `--set-file`, also on Kubernetes; `SECRETS_DIR`, on Docker only (see [Secret stores](#secret-stores)) |
| API documentation, browser access and logging | `API_DOCS_PUBLIC`, `PROXY_CORS_ORIGIN`, `RUST_LOG` |

The deployment determines internal listening ports, storage paths, edge connection timeouts and CPU
sizing from the machine. The installer does not expose these as advanced settings.

### Secrets and installation answers

**Generated secrets.** The installer creates these on the first run. It stores them in the
installation directory on VM and Docker, or in the release Secret on Kubernetes.

| Secret | Purpose |
|---|---|
| `ENCRYPTION_KEY` | Encrypts the stored credentials. Changed with `secrets rotate`, in steps (see *Changing `ENCRYPTION_KEY`*) |
| `AUTH_SECRET` | Signs sessions and tokens. Rotated with `secrets rotate` (see *Rotating `AUTH_SECRET`*), which holds the incoming or outgoing secret in a verify-only second slot while a rotation is under way |
| `INTERNAL_SERVICE_SECRET` | Authenticates the platform's own services to the admin API. Replaced in one pass with `secrets rotate INTERNAL_SERVICE_SECRET` on Docker and the VM (see *Replacing `INTERNAL_SERVICE_SECRET`*) |
| `EDGE_TOKEN` | Authenticates the gateways to the admin API |
| `POSTGRES_PASSWORD` / `POSTGRES_APP_PASSWORD` | The database's migration and runtime roles (bundled database) |

**Installation answers.** Enter these when prompted or supply them in advance with `--set` or
`--answers`.

| Input | Purpose |
|---|---|
| `SETUP_ADMIN_EMAIL` | The platform (SYSTEM) super-admin. Required |
| `TENANT_NAME` / `TENANT_SLUG` | The organisation to create (default `Default` / `default`); an empty slug creates none |
| `TENANT_ADMIN_EMAIL` | Its administrator (default: the platform administrator's address); empty skips it |
| `METRICS_ALLOW` | The sources allowed to scrape metrics, as addresses or CIDR prefixes (VM and Docker; see *Monitoring*) |

The organisation is ready for safe work: its administrator adds a provider and a person, and nothing else is
needed. The three steps are in *Getting started* in the
[Admin Guide](ADMIN_GUIDE.md#getting-started). People's AI tools must run in the `ssai` sandbox from the start.
An organisation that exists already keeps its settings after an update.

**If provisioning stops**, check which account it names. The first run generates account passwords and
saves them with an operator key and organisation key. Later runs reuse these credentials. Look in
`credentials.txt` on VM and Docker or `<release>-stowage-provision` on Kubernetes.

| What changed | What to do |
|---|---|
| You revoked a key in the console | The next run replaces it. |
| A saved password fails after a password change or restore, or an existing account has no saved password | Supply the current password with `provision --set KEY=VALUE` or `k8s provision --set KEY=VALUE`. |
| The account uses an identity provider and has no password | Supply the organisation's `installer` service account key with `--set TENANT_AK=…`. Use `OPERATOR_AK` for the platform administrator. |
| You cleared a value with `--set KEY=` | The next run generates a value for a new account. It stops if the account already exists. |

### Extensions: web search and the prompt-injection classifier

If you need web search or prompt-injection screening, install the corresponding extension
separately. Each has its own installer in the same registry as Streamscope.

| Extension | What it serves | Installer image (`docker run`) | Installer command (day-2) |
|---|---|---|---|
| Web search | A self-hosted SearXNG metasearch engine, behind the built-in web tool | `ssai-searxng-installer` | `ssai-searxng-stow` |
| Prompt-injection classifier | A prompt-injection detector with its model built in (Horizon-Labs prompt-injection-guard by default), fully offline, that the guardrail uses to screen untrusted text | `ssai-classifier-installer` | `ssai-classifier-stow` |

Follow [Getting the installer](#getting-the-installer) with the extension's image name.

```bash
docker run --rm ghcr.io/norvexlabs/ssai-searxng-installer:latest > ssai-searxng.sh
docker run --rm ghcr.io/norvexlabs/ssai-classifier-installer:latest > ssai-classifier.sh
```

Once the service is running, connect it in the console.

1. **Install the extension** and note the endpoint it prints.
2. For a private endpoint, ask the platform super-admin to add its hostname, address or prefix to
   `extensions` under **Settings → Egress**. Public endpoints need no entry.
3. Ask each organisation administrator to choose SearXNG under **Gateways → MCP → Web**, or to add the
   classifier as a detector under **Governance → Guardrail → Definitions**. The first classifier of an organisation starts to read by itself: it
   records what it finds in web pages, MCP results and the results of the users' tools, and blocks nothing until the administrator
   chooses **Block**. There is no platform default. In a new organisation, the **Default** workspace already has the built-in web tool.

**Hosted web search.** An organisation can enter its own **Staan** API key in the console to use this
European search API without installing an extension. Allow outbound HTTPS to `api.staan.ai` from the
gateway and the admin API, which runs test searches. This public address needs no egress entry. Check
your firewall if you filter outbound traffic.

**Choose a classifier model.** One extension image contains several models. Select one with
`sh ssai-classifier.sh --set CLASSIFIER_MODEL=horizon-small` or `k8s install --set …`. Set
`CLASSIFIER_MODEL` again to switch models.

| `CLASSIFIER_MODEL` | Model | Languages | Memory (peak; 2-CPU limit) | Longest input |
|---|---|---|---|---|
| `horizon-base` (default) | Horizon-Labs prompt-injection-guard, 308M | multilingual | 2.3 GiB; 2.1 GiB | 2,048 tokens |
| `horizon-small` | Horizon-Labs prompt-injection-guard small, 141M | multilingual | 1.2 GiB; 1.1 GiB | 2,048 tokens |
| `protectai-v2` | ProtectAI deberta-v3-base-prompt-injection-v2 | English | 1.3 GiB; 1.3 GiB | 512 tokens |

The extension reads long texts in parts that fit its model. You can keep your guardrail settings when
you switch models.

Allow at least 2 vCPUs if you enforce the guardrail on long pages. On two CPU cores the classifier
processes about one token per millisecond, so a long page can take longer than the **Longest wait** that
the organisation gives its classifier. See the [Admin Guide](ADMIN_GUIDE.md#detectors).

**Upgrade the classifier extension before Streamscope.** From Streamscope 2026.12.60, the gateway needs
the classifier extension 2026.12.9 or later.

| What you do | What happens |
|---|---|
| Upgrade the extension, then Streamscope | Checks continue. The new extension also serves the earlier Streamscope release |
| Upgrade Streamscope first | Checks fail until you upgrade the extension. Text is sent unchecked, or withheld if the guardrail profile says so. **Test** on the classifier says that the extension is too old |

Your own text-classification server (Hugging Face Text Embeddings Inference, for example) no longer works
as a classifier. Install the extension in its place.

**Hosted detection.** Every screened text goes to the vendor. Under **Governance → Guardrail → Definitions**, add a
classifier for Lakera Guard, Azure AI Content Safety Prompt Shields, Google Cloud Model Armor or AWS
Bedrock Guardrails. See the [Admin Guide](ADMIN_GUIDE.md) for each service. No extension is required.

Allow outbound HTTPS to the vendor from the gateway and admin API (**Test**). Model Armor
also needs `oauth2.googleapis.com` for access tokens. These public hosts need no egress entry. Check
your outbound firewall rules.

**Docker.** The gateway must be able to reach the extension. The printed address
`http://127.0.0.1:<port>` refers to the host's loopback interface. Inside the gateway container that
address points back to the container. Supply a reachable host address or install the extension with a
domain. Its front end then uses TLS and restricts access to the addresses you allow.

**Kubernetes.** Add `http://<service>.<namespace>.svc:<port>` to the private destinations in step 2
using its hostname. If `networkPolicy.enabled` is set, add the port to `networkPolicy.extraEgress`
unless it is 80 or 443.

### Public URLs and caller addresses

**Public URLs.** Open **Settings → Defaults** for the tenant. SYSTEM holds the platform default.
Streamscope uses `proxy_public_url`, `admin_public_url` and `api_public_url` for quick start examples,
OIDC callbacks, MCP OAuth metadata and browser origin lists. Initial values come from the configured
hostnames. Values saved in the console take precedence on every boot.

**Automation keys.** `AUTOMATION_KEY_IP_RATE_LIMIT_MAX` limits the number of different keys that fail
authentication from one address in a rate-limit window. The default is 60. Set it to `0` to disable
the limit. Browser sessions are unaffected.

| What happens | Result |
|---|---|
| A client repeats a revoked or mistyped key | It counts once. A single broken client cannot exhaust the shared limit this way. |
| An address exhausts its allowance of different failed keys | Further attempts receive HTTP 429 instead of 401. |
| The database is unavailable | The service cannot check the key and returns HTTP 503 `maintenance_in_progress`. Each distinct failed key still counts. An address that exceeds the limit stays throttled for the rest of the window after recovery. |

**Public discovery documents.** Clients need MCP sign-in information and A2A agent cards before they
can authenticate. Each lookup costs work. Both documents share a limit per source address on each
gateway replica.

By default, `PUBLIC_METADATA_RATE_LIMIT_MAX` allows 600 requests per
`PUBLIC_METADATA_RATE_LIMIT_WINDOW_SECS` (300 seconds). Excess requests receive HTTP 429. Allow enough
for users who share an address. Set the maximum to `0` to disable this limit.

**Identify the caller.** `TRUSTED_PROXY_HOPS` tells the gateway and admin API how many reverse proxies
you control. They use that count to distinguish addresses recorded by your infrastructure from values
supplied by the caller. This affects both limits above and the audit trail.

The default is one proxy. This covers the built-in TLS front end on VM and Docker and the Kubernetes
Ingress. Review the count if you add a load balancer or CDN. Use the same value for both services.

**Keep the same number of proxies in front of the console and API.** The console forwards the caller
address. The API counts the console as one additional trusted proxy.

If you put an authentication proxy or web application firewall only in front of the console, the API
can record that proxy's address for every user. Users then share one sign-in limit and audit address.
Put the extra proxy in front of both services or neither. This matters most if you
[limit where administrators connect from](#limit-where-administrators-connect-from).

### Allow access to private services

**Internal-egress posture** determines which private destinations Streamscope can contact.
The same check applies to providers, MCP servers, `web_fetch` and A2A agents. It checks both
literal IP addresses and the addresses that hostnames resolve to.

| Destination | What the private-network check allows |
|---|---|
| Public address | Allowed |
| RFC 1918, loopback, link-local, unique-local or site-local IPv6, or local-use NAT64 (`64:ff9b:1::/48`) | Blocked by default |
| Cloud metadata endpoint such as `169.254.169.254` | Always blocked, even if you add it to a list |

**IPv6-only networks.** If DNS64 maps public names into `64:ff9b:1::/48`, add this prefix to each list
your deployment uses. The well-known prefix `64:ff9b::/96` needs no entry because Streamscope checks
the embedded IPv4 address.

As platform super-admin, open **Settings → Egress** in the SYSTEM tenant at
`https://<console-host>/system`. You can also use `PATCH /api/v1/admin/global/egress` with an
operator key. Each type of outbound call has its own list. All lists start empty. You can add any of
the following.

- A hostname matches exactly. `vllm.corp.lan` does not cover `a.vllm.corp.lan`. You trust
  whatever address your DNS returns for that name.
- An IP address or CIDR prefix can cover one host or a network, for example `10.20.0.15`,
  `10.20.0.0/16` or `fd00::/8`.
- `*` allows every private address except destinations that are always blocked.

Changes apply to new connections on all gateways and to console checks within seconds. You do not need
a restart. Existing streams continue until they finish. The platform audit trail records each change.
These lists apply across organisations. Organisation administrators cannot edit them.

| List | What it covers | Who supplies the address | Risk of listing more than you need |
|---|---|---|---|
| `llm` | Model providers: requests, the server check, model discovery, replica endpoints, engine gauges | An organisation administrator | Moderate: an administrator could probe the listed range from the gateway |
| `mcp` | MCP servers and their sign-in (OAuth) endpoints | An organisation administrator | Moderate |
| `a2a` | A2A agents and their cards | An organisation administrator | Moderate |
| `oidc` | Identity providers (discovery, signing keys, token exchange) | An organisation administrator (its sign-in settings) | Moderate |
| `extensions` | The web-search backend and the guardrail classifier | An organisation administrator | Moderate |
| `export` | The products organisations send their sessions to | An organisation administrator | High: conversations are sent to the listed addresses |
| `upstream_token` | The sign-in endpoints an Azure OpenAI (Entra ID) or Google Vertex AI provider exchanges its stored credential at | A fixed list of Microsoft and Google endpoints | Low reach, but the request carries a live credential: list only a private stand-in |
| `secret_store` | Your [secret stores](#secret-stores), and where the gateway signs in to them | The operator, in a file | Low |
| `web` | The `web_fetch` tool | Any end user, or a model | High: list only what users may read |
| `cimd` | An MCP client's published details | **Anyone, without signing in** | Highest: an anonymous caller makes the gateway fetch from the listed addresses |

**Example.** For an internal deployment, add `vllm.corp.lan` or `10.20.0.0/24` to `llm`. Put MCP
servers in `mcp`, the identity provider in `oidc` and extensions in `extensions`. Leave `web` and
`cimd` empty if you have no private destinations for them.

If you also use a public MCP server such as GitHub's, only the private server needs an entry. Prefer
exact names and narrow prefixes to `*`.

**Private certificates.** As SYSTEM super-admin, import the issuing CA under **Settings → System →
Trusted CAs**. Console checks use it immediately. Restart each gateway to load it. On Docker, run
`ssai-stow restart proxy`.

**AD FS for sign-in and apps.** Only the admin service needs network access to AD FS. It
contacts AD FS at sign-in. For apps such as LibreChat that pass AD FS tokens to the gateway, it also
reads signing keys every five minutes. Gateways receive those keys in their configuration. They need
no route to AD FS, even from a different network zone.

If AD FS uses a private address or your own CA, check the following settings. See *Apps* in
the [Admin Guide](ADMIN_GUIDE.md).

| What you allow | Where | Why |
|---|---|---|
| The AD FS host name (for example `adfs.corp.example.com`) or its address | The `oidc` list, Settings → Egress | Without it, every call to AD FS on a private address is refused. The page **Auth → Apps** then says "the address is refused by the gateway's outbound rules". |
| The certificate authority that issued AD FS's certificate | *Trusted CAs*, Settings → System | AD FS usually has a certificate from the company's own authority. The admin service uses an imported authority at once, with no restart. |

Your firewall must also let the admin service reach AD FS on the port of its issuer URL (usually 443).

### Secret stores

**The idea.** Streamscope encrypts each credential that an administrator types in the console. But many companies already
have a secret store, for example OpenBao or AWS Secrets Manager, and want each key to stay there. You can declare your stores.
In the console, an administrator then writes *where* the key is, not the key. The gateway reads it in the store, keeps it only
in memory, and takes the new value when it changes.

**Example.** The key of a provider is in OpenBao, at `acme/openai`, in the field `key`. In the console, the API key of the
provider is `secret://main/acme/openai#key`. When you replace the key in OpenBao, nothing has to change in Streamscope.

| Word | What it means |
|---|---|
| Store | One secret store that you declare, with a name. `main` in the example |
| Reference | The text `secret://<store>/<path>#<field>`. It says where a secret is |
| Allowed secrets | The start of the paths that one organisation may use. Without it, an organisation can use nothing |

#### Set up a store

This example uses OpenBao. HashiCorp Vault takes the same steps, with the command `vault`.

**1. In the store, give the gateway the right to read.** Use an identity made only for the gateway.

```bash
bao policy write streamscope - <<'EOF'
path "secret/data/*" { capabilities = ["read"] }
EOF
bao auth enable approle
bao write auth/approle/role/streamscope token_policies=streamscope token_ttl=1h token_max_ttl=24h
bao read auth/approle/role/streamscope/role-id
bao write -f auth/approle/role/streamscope/secret-id
```

The last two commands print the `role_id` and the `secret_id`:

```
role_id    e29a7150-b5c5-c3a5-4f62-6682b53d4868
secret_id             0b5183c3-e562-b63f-7d46-50a8ec19db45
```

**2. Write two files.** `stores.yaml` names the stores. It holds no secret.

```yaml
stores:
  - name: main
    kind: openbao
    address: https://bao.example.com
    mount: secret
    sign_in: { method: approle, role_id: e29a7150-b5c5-c3a5-4f62-6682b53d4868 }
```

`sign-in.yaml` holds the secret of each sign-in, under the name of its store.

```yaml
main: { secret_id: 0b5183c3-e562-b63f-7d46-50a8ec19db45 }
```

**3. Give both files to the installer.** It keeps their content with its other secrets, so you can delete the second file after.

| Deployment | Command |
|---|---|
| Docker | `<dir>/ssai-stow --dir <dir> --set-file SECRET_STORES=stores.yaml --set-file SECRET_STORE_SIGN_IN=sign-in.yaml` |
| VM appliance | `sudo ssai-stow install --set-file SECRET_STORES=stores.yaml --set-file SECRET_STORE_SIGN_IN=sign-in.yaml`, on the VM, after you copied the two files there |
| Kubernetes | `ssai-stow k8s upgrade --set-file SECRET_STORES=stores.yaml --set-file SECRET_STORE_SIGN_IN=sign-in.yaml` |

The gateway and the admin service restart. Both read the stores, so both need a network route to them.

**4. Allow a private address.** If the store has a private address, open **Settings → Egress** at `https://<console-host>/system` and
add its host name to **Secret stores**. See [Allow access to private services](#allow-access-to-private-services). On Kubernetes, a
store on another port than 443 also needs a rule in `networkPolicy.extraEgress`.

**5. Look at the result.** At `https://<console-host>/system`, open **Settings → Secret stores**. The store is **Not read yet**, or the page says
what is wrong in its declaration. The gateway reads a store when the first secret is used, so the state becomes **Answers** or
**Does not answer** after step 6. On Kubernetes, the admin service runs as several copies, and each one shows only what it read itself: if the
page still says **Not read yet**, load it again.

**6. Allow an organisation to use secrets.** Open the organisation, then **Secret stores**. The
[Admin Guide](ADMIN_GUIDE.md#keep-keys-in-your-own-secret-store) continues from there.

#### Choose the kind

A secret in the second column goes in `sign-in.yaml`. Every other setting goes in `stores.yaml`.

| `kind` | Settings, and the secret of the sign-in | Path and field |
|---|---|---|
| `openbao`, `vault` | `address`, `mount` (default `secret`), `namespace`. Key-value engine version 2. Sign-in `approle`: `role_id`, secret `secret_id`. Sign-in `token`: secret `token`. Keep the policy `default` on the token or on the role: with it, the gateway can tell a token that ended from a secret that it may not read. Without it, a secret that you close to the gateway stays in use for up to 24 hours | The path in the engine. A field is needed |
| `aws_secrets_manager` | `region`. Sign-in `client`: `access_key_id`, secret `secret_access_key`; `role_arn` to take a role | The name. A field only for a JSON secret |
| `aws_parameter_store` | The same | The name without its first `/` |
| `google` | `project`; `location` for regional secrets. Sign-in `client`: secret `service_account_key`, the JSON key as text | The name. A field only for a JSON secret |
| `azure` | `address` (`https://<name>.vault.azure.net`). Sign-in `client`: `tenant`, `client_id`, secret `client_secret` | The name, in lower case. A field only for a JSON secret |
| `doppler` | `project`, optional. Secret `token`, with no `sign_in` | `project/config`, or `config` when the store has a project. A field is needed |
| `akeyless` | `address` of your own gateway, optional. Sign-in `access_key`: `access_id`, secret `access_key` | The name without its first `/` |
| `delinea_dsv` | `address`. Sign-in `client`: `client_id`, secret `client_secret` | Folders with `/`. A field is needed |
| `delinea_secret_server` | `address`. Sign-in `password`: `username`, secret `password`. Sign-in `client`: `client_id`, `platform`, secret `client_secret` | `folder/name`. The field is the slug of the field |
| `onepassword` | `address` of your Connect server. Secret `token`, with no `sign_in` | `vault/item`, by their ids. A field is needed |
| `infisical` | `address`, `project_id`. Sign-in `client`: `client_id`, secret `client_secret` | `environment/folder`. The field is the name of the secret |
| `conjur` | `address`, `account`. Sign-in `client`: `login` (`host/…`), secret `api_key` | The id of the variable. No field |
| `cyberark_ccp` | `address`, `app_id`. No secret: the vault knows the gateway by its address. A client certificate is not supported | `safe/object`. No field |
| `file` | `root`, a directory. On Kubernetes and Docker, not on the VM: see [Secrets that are files](#secrets-that-are-files) | The file, or a directory and a file in it |

A path is made of letters, digits, `_`, `-` and `.`, with `/` between its parts. A secret with a space in its name cannot be used.

**What was tested with a real server.** OpenBao, HashiCorp Vault, Infisical, Conjur and files. The other kinds follow the
vendor's published interface and were tested against a copy of it that we wrote, not with a real account. Use **Check** in the console before you
depend on one.

**More settings, for every kind:**

| Setting | What it does |
|---|---|
| `name` | Lower-case letters, digits and `-`. **Never change it**: every reference holds it |
| `refresh_secs` | How often a secret in use is read again: 5 minutes for most kinds, 15 minutes for AWS Secrets Manager, Google and Azure, 1 hour for Akeyless and Delinea DevOps Secrets Vault, 30 seconds for files |
| `reads_per_minute` | The most reads that one gateway makes in a minute |

Several stores can be in one file. An error in one store stops only that store.

#### Kubernetes: no secret to keep

A pod can prove who it is, so no `secret_id` or key is needed. Kubernetes writes a short token in a file and replaces it. The store checks it.

```yaml
# values.yaml
secretStores:
  tokens:
    - { name: main, audience: https://bao.example.com }
```

```yaml
# stores.yaml
    sign_in: { method: workload, mount: kubernetes, role: streamscope, token_file: /run/secrets/tokens/main/token }
```

In the store, the role must name the same audience. This sign-in exists for these kinds:

| `kind` | Settings of `workload`, with `token_file` |
|---|---|
| `openbao`, `vault` | `mount`, `role` |
| `aws_secrets_manager`, `aws_parameter_store` | `role_arn` |
| `google` | `audience`: the provider of the workload identity pool |
| `azure` | `tenant`, `client_id` |
| `akeyless` | `access_id` |
| `conjur` | `service_id`, and `host` when the token does not name it |

`secretStores.serviceAccountName` gives the pods a service account that you made.

#### Secrets that are files

Another tool can write your keys as files, for example the agent of your secret store. The gateway reads them every 30 seconds, so a
new key needs no restart.

**On Kubernetes**, a tool such as External Secrets writes your keys into Kubernetes Secrets. The gateway reads them from there.

```yaml
# values.yaml
secretStores:
  secrets:
    - { name: acme, secretName: acme-provider-keys }
```

```yaml
# stores.yaml
  - { name: cluster, kind: file, root: /etc/streamscope/secrets }
```

The key `openai` of that Secret is then `secret://cluster/acme#openai`.

**On Docker**, give the directory where the tool writes:

```yaml
# stores.yaml
stores:
  - { name: host, kind: file, root: /run/external-secrets }
```

```bash
<dir>/ssai-stow --dir <dir> --set SECRETS_DIR=/srv/ai-secrets --set-file SECRET_STORES=stores.yaml
```

The file `/srv/ai-secrets/acme/openai` is then `secret://host/acme/openai`.

| Rule | Why |
|---|---|
| Write an absolute path, and check it | Docker creates a directory that does not exist. The store then says that its root is empty |
| The user id `65532` must be able to read the files | The gateway runs with this id, and never as root |
| The tool replaces the files, not the directory itself | The gateway keeps the directory that it had at its start |
| The tool writes a new file, then renames it over the old one | A file that is written in place is empty for a moment. A request that comes then is refused |
| Keep the keys in a folder, such as `acme/`, and leave the folder when you delete a key | The gateway then stops using the key at the next read. If the whole directory is empty, it looks like a disk that is not mounted, and the gateway keeps the last value for up to 24 hours |
| The directory is not in the backups of Streamscope | It belongs to the other tool |

On the VM this kind cannot be used.

#### When a key or the store changes

| What happens | What the gateway does |
|---|---|
| You replace a key in the store | It reads the new value at the next read. If the provider refuses the old key before that, it reads at once and sends the request again, one time |
| The store does not answer | It keeps the last value for 24 hours (`SECRET_STALE_MAX_SECS`), and an [alert](#streamscopesecretstorefailing) starts. After that, or when it never had the value, the request is refused |
| The secret is deleted, or the store refuses the gateway | It stops using the value at the next read |
| You remove the allowed secrets of an organisation | Its next requests are refused, in a few seconds |
| The gateway starts while the store is down | It starts, at most 30 seconds later than usual. Only the requests that need this store are refused |

**Replace the sign-in before it ends.** Note the end date of a `secret_id` or a client secret. Make the new one, run the installer again with the
new `sign-in.yaml`, look at **Settings → Secret stores**, then delete the old one. No request fails.

**What the gateway never does.** It does not write a value to its database, its disk, a log or an audit record. It does not follow a
redirect from a store. It does not write to a store.

**Going back to an earlier release.** An earlier release does not know references: what uses one is refused there. It works again after you upgrade.

### Browser access and proxy authentication

**The idea.** Browser access settings control which sites may call the gateway. Authentication
settings determine who can sign in to the console.

**Example.** If you use Authelia to authenticate users, protect both the console and API
before you enable header authentication.

| What to configure | VM and Docker | Kubernetes |
|---|---|---|
| Allowed browser origins | `PROXY_CORS_ORIGIN`. Empty allows any origin by default. | Set the same variable in `proxy.extraEnv`. |
| Log filter | `RUST_LOG` | `adminApi.rustLog` and `proxy.rustLog` |
| Interactive API reference at `/api/docs` | `API_DOCS_PUBLIC` defaults to public access without sign-in. Set it to `false` to disable public access. | Set the variable in `adminApi.extraEnv`. |

**Before enabling header authentication**, make sure every route to both the console and the **API
hostname** passes through your authentication proxy. The API issues sessions. With `AUTH_MODE=header`,
Streamscope accepts `X-Auth-Request-*` as proof of identity. Direct access could let a caller sign in
as any existing account without credentials.

Set `HEADER_AUTH_TRUSTED_PROXY` to the proxy name, for example `authelia`. On Kubernetes use
`adminApi.headerAuthTrustedProxy`. This setting records your assurance that only the proxy can reach
the services. Streamscope cannot verify the network layout. With the default empty value, the admin
API refuses to start in header mode and Helm refuses to render the chart.

For single sign-on without an authentication proxy, use OIDC in standard mode. Streamscope verifies
the provider's signature itself.

**Choose the tenant.** Header authentication establishes identity on every request. You must also
control which tenant the request can reach.

| Deployment | Setting |
|---|---|
| One tenant | Set `HEADER_AUTH_TENANT_SLUG` to its slug. A fixed slug always wins. |
| System tenant | Leave the slug empty and keep `HEADER_AUTH_TRUST_TENANT_HEADER` at its default, `false`. |
| Several tenants | Trust `X-Tenant-Slug` only if the proxy sets it independently for each virtual host. |

For multiple tenants, leave the fixed slug empty and set `HEADER_AUTH_TRUST_TENANT_HEADER=true` **only
if your proxy overwrites the incoming header**. Streamscope cannot tell whether the proxy or the
caller supplied it.

**VM and Docker.** The TLS front end removes the caller's `X-Tenant-Slug` on both hostnames. It copies
only the value returned by the authentication service. With header trust enabled, this service chooses
the tenant. The console forwards that choice. If a browser opens a page for another tenant, the
console redirects it to the selected tenant. It refuses other requests to the wrong tenant.

Normal sign-in binds a session to a tenant and limits where the browser sends it. In header mode,
identity headers act as credentials on each request. If your proxy chooses the tenant from the
requested address and you have no fixed slug, changing the address can change the tenant.

Access still requires an allowed email domain and a matching console group mapping. The same groups
can grant access in several tenants. **A refusal for lack of a matching group revokes an existing
account in that tenant.** Pin the slug when serving one tenant.

The Helm settings are `adminApi.headerAuthTenantSlug` and `adminApi.headerAuthTrustTenantHeader`.

**Enable header mode on a VM or Docker host.** First review the machine access exceptions below. Set
`AUTH_MODE=header`, `HEADER_AUTH_TRUSTED_PROXY` and `FORWARD_AUTH_ADDRESS` together. The address must
be reachable from the deployment and use `[http[s]://]host[:port]`. Set the check path with
`FORWARD_AUTH_URI` and the browser sign-out destination with `AUTHELIA_LOGOUT_URL`.

```bash
sudo ssai-stow install --set AUTH_MODE=header --set HEADER_AUTH_TRUSTED_PROXY=authelia \
  --set FORWARD_AUTH_ADDRESS=authelia:9091 --set FORWARD_AUTH_URI=/api/authz/forward-auth
```

In every sign-in mode the built-in front end removes incoming `X-Auth-Request-*` and `X-Tenant-Slug`
on both console and API requests. For header authentication it asks the authentication service and
forwards only the identity it returns. Without a service address, nobody can sign in through header
mode. Gateway requests use API keys and do not pass through this identity check.

**Keep machine clients working.** Authentication covers the entire API hostname. Automation keys, CLI
requests and MCP OAuth discovery and token requests have no browser session. Before switching modes,
configure the authentication service's bypass rules for `/api/v1/cli/*`, `/.well-known/*` and
`/oauth/*` or their equivalents. Check automation access too. This also applies on Kubernetes.

**Kubernetes.** Use `adminApi.authMode` and `adminApi.headerAuthTrustedProxy`. The chart neither
authenticates Ingress requests nor removes incoming identity headers. Protect both hostnames and
configure the authenticator to discard `X-Auth-Request-*` and `X-Tenant-Slug` before setting its own
values. Otherwise a caller who reaches either host could impersonate an account.

**Provision accounts from an asserted identity.** Leave `ALLOW_OIDC_CLAIM_EXCHANGE` at `false` for
normal OIDC. Streamscope already checks the provider signature. Enabling this option lets an internal
service assert identities for both console administrators and portal users. Use it only with your own
verified identity source. Both assertion paths are disabled by default.

On VM and Docker use `--set ALLOW_OIDC_CLAIM_EXCHANGE=true`. On Kubernetes set the variable in
`adminApi.extraEnv`.

### Limit where administrators connect from

**The idea.** A stolen administrator password or key works from any network. You can tell Streamscope
which networks administrators connect from. It then refuses administration from every other address,
even with the right password. Users are not affected: the portal, the gateway and the command line
keep working from everywhere.

There are two lists, because two groups of people administer Streamscope.

| Setting | Who it limits |
|---|---|
| `ADMIN_ALLOW` | The administrators of every organisation |
| `SYSTEM_ALLOW` | The platform administrators: the system tenant, the first-run setup and the actions across organisations |

Each list holds IPv4 and IPv6 addresses and networks (CIDR prefixes), separated by commas. The default
is `0.0.0.0/0, ::/0`, which means every address. The lists are independent: an address on one is not
on the other.

**Example.** Your administrators work from the office network `203.0.113.0/24` and over IPv6 from
`2001:db8:a::/48`. The platform team connects through one VPN address, `198.51.100.7`.

| Deployment | What to do |
|---|---|
| VM | `ssh -t <user>@<vm> sudo ssai-stow install --set ADMIN_ALLOW=203.0.113.0/24,2001:db8:a::/48 --set SYSTEM_ALLOW=198.51.100.7` |
| Docker | `streamscopeai/ssai-stow --dir ./streamscopeai --set ADMIN_ALLOW=203.0.113.0/24,2001:db8:a::/48 --set SYSTEM_ALLOW=198.51.100.7` |
| Kubernetes | Set `adminApi.adminAllow` and `adminApi.systemAllow` in your `--values` file, then upgrade |

The change restarts the admin service. It applies at once to everybody, also to administrators who are
already signed in.

**Before you set a list, check which address Streamscope sees.** It can differ from the one you expect.

1. Sign in to the console from the network you want to allow.
2. Read the log of the admin service: `ssai-stow logs admin-api` (on Kubernetes, `kubectl logs` of the admin API).
3. Find the line `console sign-in: the address the administration lists read`. Make sure the list holds its `address`. Use this
   line and not the IP address in **Audit → Security**, which can show a best guess.

| The address in the line | What it means |
|---|---|
| Your own public or office address | The list will work. |
| `unknown: do not set a list yet` | The proxies in front do not pass the address on as configured. Every administrator would be refused. Check `TRUSTED_PROXY_HOPS` first. |
| The same address for everybody, such as `172.18.0.1` | Something in front hides the caller. Do not set a list yet: it would admit everyone or no one. |

Common causes of one address for everybody:

- **Docker on the same machine.** A browser on the Docker host may appear as the bridge gateway.
- **Kubernetes.** The load balancer replaces the address. Many controllers need
  `externalTrafficPolicy: Local` on their Service, or the PROXY protocol.
- **An extra proxy or CDN.** Check `TRUSTED_PROXY_HOPS` under
  [Public URLs and caller addresses](#public-urls-and-caller-addresses). Put the same number of
  proxies in front of the console and the API.

If users connect over IPv4 and IPv6, list both. An entry for one does not cover the other.

**What the lists cover**

| Checked | Open from everywhere |
|---|---|
| Console sign-in with a password, single sign-on or an authentication proxy | The user portal and its API |
| Every console page and action of an open session | Portal automation keys of workspace managers |
| Every admin API request, also with an automation key (`ak-…`) | The gateway: model, MCP and agent requests |
| Opening and accepting an administrator invitation | The `ssai` command line and its sign-in |
| First-run setup (`SYSTEM_ALLOW`) | MCP client sign-in, health checks and the API reference |

Signing out of the console also works from everywhere.

Scripts that use an operator key or an admin automation key need their address on the list too. An
operator key belongs to the platform, so `SYSTEM_ALLOW` applies to it.

**What a refused person sees.** The console shows a page that says it is not available from their
network address. They stay signed in and can continue from an allowed network. The API answers HTTP 403:

```json
{"error":{"message":"administration is not allowed from your network address","type":"auth_error","code":"admin_address_refused"}}
```

The answer does not say which addresses are allowed, or whether the account exists. The admin service
logs each refusal with the address and the setting. Refused sign-ins also appear under
**Audit → Security**.

**Requests from inside the deployment** are not limited. The installer signs in from there on each
update. On Kubernetes, a pod that calls the admin API's Service directly does not pass the Ingress,
so the lists do not apply to it. To close that path, turn on `networkPolicy.enabled` (see
[Hardening](#hardening)).

**Get back in after a mistake.** The lists live in the installation's settings, not in the console.
You can always change them from the host or the cluster.

| What happened | What to do |
|---|---|
| You locked yourself out | Run the command above with the right addresses. To open access again, give an empty value: `--set ADMIN_ALLOW= --set SYSTEM_ALLOW=`. On Kubernetes remove the two values and upgrade. |
| The admin service does not become ready after the change | One entry is not an address or a network. Read `ssai-stow logs admin-api`: the message names the setting and the position of the entry. Correct the value and run the command again. |
| On Kubernetes the upgrade stops before it changes anything | The value is empty. Write the addresses, or remove the value to allow every address. |

Streamscope never ignores an entry it cannot read, because the list would then be wrong without
anyone noticing. The admin service refuses to start instead, and the portal and sign-in wait with it.
Host names and ranges such as `10.0.0.1-10.0.0.9` are not accepted.

### Request limits, memory and cache capacity

**Media size.** When an organisation stores media in the audit trail, `EDGE_BLOB_MAX_MB` limits each
image, audio clip or document. The default is 32. Organisations can set a lower limit. Larger files
appear as stripped placeholders.

VM and Docker use the fixed default. On Kubernetes, set identical values in `adminApi.extraEnv` and
`proxy.extraEnv`. The admin API and gateways read the value at startup. Both need memory during
transfers, so keep the value well below each service's memory limit.

**Request size.** `MAX_BODY_SIZE_BYTES` defaults to 33554432 (32 MiB). This covers typical coding
agent requests. A provider may accept larger requests, such as 128 MB for the Anthropic Messages API.
As super-admin, change the setting under **Settings → System → Request limits** and restart the gateway. Check the
effective limit in its startup log.

**Request memory.** Model requests and token counts share a budget on each gateway. Translating
between protocols can require several copies. While uploading, a request reserves the bytes received
so far. Once received, it reserves six times the body size. During streaming it holds three times the
size until the gateway writes the audit record to its disk buffer.

| Response | Why it happens | What to do |
|---|---|---|
| HTTP 413 | The body exceeds the effective size limit. The gateway stops reading it. | Reduce the body or check both the configured size and memory budget. |
| HTTP 429 with `Retry-After: 1` | After upload, the request needs more memory than is currently free. | Retry after one second. Coding agents and provider SDKs generally retry. For repeated [memory refusals](#streamscopelimitreached), increase gateway memory or add replicas. |

Unless you set `REQUEST_MEMORY_MIB`, the budget is 35% of the gateway memory limit, or 1 GiB without a
limit. The minimum is 64 MiB even with an explicit setting. Change it in **Settings → System → Request limits** only
if you need a different share. Stay within the gateway's memory limit and restart to apply.

A single model request can use at most one twelfth of the budget for its body. This leaves room for
other requests. The lower of this cap and `MAX_BODY_SIZE_BYTES` applies.

| Gateway memory | Default budget | Approximate body cap |
|---|---|---|
| 512 MB | 35% | Just under 15 MiB |
| 800 MB (minimum host) | 280 MB | 23 MiB |
| 1 GiB (default Kubernetes replica) | 360 MB | Just under 30 MiB |

The coding agent requests measured here stayed below 12 MiB. MCP, A2A, media and pass-through requests
have separate size limits. Response caching, session detection, web fetches and buffered answers have
separate budgets.

**Web fetch memory.** `WEB_FETCH_MEMORY_MIB` limits concurrent fetches to 96 MiB by default.
The minimum is 16 MiB. Change it in **Settings → System** and restart the gateway.
A page larger than the entire budget is too large. If other fetches hold the memory,
the gateway responds with “too many requests”.

For scale, 64 callers continuously fetching 8 MB pages through a 512 MB gateway used about
220 MB at peak. With 256 KB pages, the gateway also stayed within its limit. In another
workload, 400 agents fetched pages on 40% of their steps and used about 310 MB in total.
These figures describe the whole gateway, including work outside the fetch budget.

**Response cache.** Each tenant decides whether to use caching (see the [Admin
Guide](ADMIN_GUIDE.md)). Each gateway replica keeps its own cache in memory. Restarting clears it. The
next request computes the answer again.

| Setting | Default | Scope |
|---|---|---|
| `RESPONSE_CACHE_MAX_MB` | 15% of replica memory, or 256 MB without a limit | All tenants on this replica. Set `0` to prevent storage. |
| `RESPONSE_CACHE_MAX_ENTRIES_PER_TENANT` | 2000 | Entries per tenant |

When the cache fills, responses still reach callers. The audit trail records that the gateway did not
store them. Consider higher limits on hosts with spare memory and many repeated requests.

**Session tracking.** A gateway replica remembers recent turns so it can recognise a conversation even
when the caller provides no session ID. Turns share common content, so a long conversation costs
little more than its latest turn. Tracking survives a restart.

`SESSION_DETECTOR_MAX_MB` defaults to 10% of replica memory with a minimum of 32 MB, or 256 MB without
a memory limit. Here, `0` removes the ceiling. At capacity, the gateway forgets the least recently
active users' conversations first. A forgotten conversation without an explicit ID starts a new
session. Raise the limit if many users run long agent sessions.

#### Gateway memory examples

**The idea.** The number of active agents tells you how many people are working.
The number and size of requests in progress tell you how much memory their work needs.

**Example.** A gateway with a **512 MiB** limit served **400 active agents** in a 15-minute
test. Each agent waited 5 to 15 seconds between steps. They sent model requests, called MCP
tools through a virtual server and searched and fetched web pages. The simulated sessions
were small, up to about 250 KB. Gateway application memory peaked at **310 MiB**. It was
still increasing by about 4 MiB per 10 minutes when the test ended. Allow for longer sessions
when you choose a size.

A separate two-hour test replayed recorded sessions for 250 active developers. The median
input was about 117,500 tokens. Up to 79 requests ran at once. These results show why a
smaller team can need more gateway memory.

| Gateway limit | What happened with the recorded sessions |
|---|---|
| 512 MiB | Clients retried requests after HTTP 429 responses. About 8% of requests had no answer within one minute. |
| 2 GiB | Gateway application memory peaked at 594 MiB. No request was refused for lack of memory. |

For a similar team, allow at least **1 GiB for the gateway** as a starting estimate.
The two measured limits were 512 MiB and 2 GiB. Check your own peak load using the
[VM sizing calculations](#vm-sizing). For a burst of simultaneous large turns, increase
gateway memory or add gateway replicas where supported.

#### Memory for models' programs

**The idea.** An administrator can let models
[run code with MCP tools](ADMIN_GUIDE.md#run-code-one-program-for-many-tool-calls). Programs need
memory while they run and while they wait for their tools. They have their own part of the gateway's
memory: at most 20% of its limit. They cannot take the memory of other requests. When their part is
full, the gateway refuses or stops programs, and everything else continues.

**Choose the size.** Set the gateway's memory limit for the number of people who use it.

| People | Memory limit of each gateway | Programs' part | Programs at the same time | For one person |
|---|---|---:|---:|---:|
| Any | Less than 1 GiB | – | None: the tool `run_code` is not offered | – |
| Up to 250 | 1 GiB | 205 MiB | 128 | 16 |
| Up to 500 | 2 GiB | 410 MiB | 256 | 32 |
| Up to 1,000 | 4 GiB | 819 MiB | 512 | 64 |
| More than 1,000 | 8 GiB, or more gateways | 1,638 MiB | 1,024 | 128 |
| – | No limit | 820 MB | 512 | 64 |

- This is in addition to the memory for model requests. Use the larger of this table and
  [VM sizing](#vm-sizing).
- On a VM, the gateway gets 20% of the RAM. A VM with 8 GB gives it about 1.6 GB, which is enough
  for programs. A VM with 4 GB is too small for them.
- On Kubernetes, set the limit in the gateway's `resources`. Each replica has its own part.

**What the gateway counts.**

| What | How much |
|---|---|
| A program that computes | 64 MiB, for a small number of programs at once. The others wait for their turn. |
| A program that waits for its tools | What it keeps, at most 8 MiB. Most programs keep much less than 1 MiB. |
| The answer of a tool | Four times its size, from the first byte until the program has read it |

One person can use at most a quarter of the memory that programs keep. So one person cannot stop the
programs of the others.

**What the model sees when the memory is full.** A new program is refused before it makes a call. A
running program gets an error for the call whose answer does not fit, or it is stopped. The model is
told which calls were made, and to ask for less or try again later.

**Change the part.** Set `MCP_PROGRAM_MEMORY_MB` in **Settings → System → Models' programs** and
restart the gateway.

| Value | Effect |
|---|---|
| Empty (default) | 20% of the gateway's memory limit |
| `0`, or less than `200` | This gateway runs no programs |
| `200` or more | This number of MB, but never more than half of the memory limit |

The chart **Limits reached** of the [dashboard](#monitoring--prometheus-metrics) shows each program that was
refused or stopped (`run_code`). To see how much memory programs hold now, read the gateway's
[debug page](#the-debug-page).

### Monitoring — Prometheus metrics

**The idea.** A gateway in production needs a few signs that say "something needs attention", and a way to
find the cause. Streamscope AI gives you 35 alerts and one dashboard for this. The dashboard answers two
questions, in this order:

1. **Is everything healthy?** At the top, the alerts that fire now. Under them, twelve tiles, one for each part.
   Each tile shows its figure and its limit. A plain tile is healthy. A coloured one is past its limit: amber (look
   at it today) or red (act now).
2. **Why not?** Under the tiles, each part has a row with two to four charts. A red dashed line is the limit of an
   alert.

The same dashboard exists for Grafana, Kibana and Zabbix.

**Example.** The tile **Providers** is amber and says **1 failing**. In the row **Providers**, the chart **Failed calls
by provider** shows that 40 % of the calls to one provider fail, and that the others are healthy. The provider
has a problem, not your gateway.

#### Set up monitoring

**1. Let your monitoring system read the metrics.** The gateway and the admin API each have an internal metrics
port. It needs no sign-in, so keep it closed to everyone else. It holds counts only: no organisation, user, key,
model or conversation is named.

- **VM and Docker.** The front end exposes `metrics-gateway` and `metrics-api`. In TLS modes each has its own
  host name, for example `https://<metrics-gateway-host>/metrics`. Name the addresses that may read them:
  `--set METRICS_ALLOW=10.0.0.5,192.168.10.0/24`, at installation or later. An empty list answers HTTP 403 to
  everyone. Use the source address that the front end sees: a Docker host itself can appear as the bridge
  gateway.
- **Kubernetes.** The internal Service has the port `metrics.port` (9464 by default, `0` turns it off). With
  NetworkPolicy enabled, allow your monitoring namespace in `metrics.scrapeNamespaceSelector`, for example
  `{kubernetes.io/metadata.name: monitoring}`. For Prometheus Operator, set
  `metrics.serviceMonitor.enabled: true`.

Read **every replica** at its own address, and give the gateway and the admin API a job each.

**2. Load the alerts and the dashboard.** The files are in the monitoring documentation, in one directory for
each tool, with a README that gives the steps.

| Tool | What to load |
|---|---|
| Prometheus | `prometheus/rules.yaml`, in `rule_files:` |
| Grafana 10.4 or later | `grafana/streamscope.json`, under **Dashboards → New → Import** |
| Kibana | `kibana/streamscope-dashboards.ndjson`, under **Stack Management → Saved Objects → Import**, and the alerts with `kibana/install-rules.py` |
| Zabbix 7.0 or later | `zabbix/streamscope-templates.yaml`, under **Data collection → Templates → Import** |
| Kubernetes | Set `metrics.prometheusRule.enabled` and `metrics.grafanaDashboards.enabled` in the chart. Give the labels that your Prometheus and your Grafana select. |

**3. Send each alert to the right place.** Every alert has a `severity`:

| Severity | What it means | What to do with it |
|---|---|---|
| `critical` | Users or your audit trail are affected now, or will be soon. | Call someone. |
| `warning` | A part works badly, or will fail if nobody acts. | Open a ticket. |

Each alert also has a `runbook_url` (the instructions below), and a `panel` (the dashboard panel to open) if the
dashboard shows it.

#### Read the tiles

| Tile | Healthy | Coloured when | Alert |
|---|---|---|---|
| Gateways | As many as you run, for example **3 of 3** | Red at 0 | [GatewayMetricsAbsent](#streamscopemetricsabsent) |
| Gateway errors, 1 h | Near 0 % | Red above 1.44 % | [GatewayAvailabilityBurn](#streamscopegatewayavailabilityburn) |
| Slowed by the gateway | Under 1 % of the requests of the last hour took over 65 ms in the gateway | Amber above 1 % | [GatewayOverheadSlow](#streamscopegatewayoverheadslow) |
| Providers | **All answer** | Amber when a provider fails more than 10 % of its calls | [ProviderFailing](#streamscopeproviderfailing) |
| Refused, no capacity | 0 % | Amber above 5 % | [CapacityShort](#streamscopecapacityshort) |
| Audit records lost | 0 in the last hour | Red above 0 | [AuditRecordsLost](#streamscopeauditrecordslost), [AuditRowsRefused](#streamscopeauditrowsrefused) |
| Audit delay | A few seconds | Amber above 15 minutes | [AuditDeliveryLate](#streamscopeauditdeliverylate) |
| Configuration age | A few seconds | Red above 5 minutes | [ConfigSyncStale](#streamscopeconfigsyncstale) |
| Control plane | As many as you run, for example **2 of 2** | Red at 0 or degraded | [AdminDegraded](#streamscopeadmindegraded), [AdminMetricsAbsent](#streamscopemetricsabsent) |
| Database waits failed | 0 in the last 15 minutes | Amber above 0 | [DbPoolAcquireTimeouts](#streamscopedbpoolacquiretimeouts) |
| Jobs overdue | 0, for example **0 of 8** | Amber above 0 | [WorkerFailing](#streamscopeworkerfailing) |
| Fullest memory | Under 90 % | Amber above 90 % | [MemoryNearLimit](#streamscopememorynearlimit) |

A tile changes at once. Its alert waits a few minutes first, so that a short problem calls nobody. A tile that
says **no traffic** had no request to measure.

Zabbix shows one host for each replica, so its dashboard is in two parts: the gateway's panels and the control
plane's.

#### Find an alert

Use the part of the alert name after `Streamscope`. For example, for `StreamscopeConfigSyncStale`, select
**ConfigSyncStale**.

| Part | Alerts |
|---|---|
| Gateway | [GatewayAvailabilityBurn](#streamscopegatewayavailabilityburn), [GatewayOverheadSlow](#streamscopegatewayoverheadslow), [MetricsAbsent](#streamscopemetricsabsent), [ReplicaDown](#streamscopereplicadown) |
| Providers | [ProviderFailing](#streamscopeproviderfailing), [UpstreamBreakersOpen](#streamscopeupstreambreakersopen) |
| Capacity | [CapacityShort](#streamscopecapacityshort), [LimitReached](#streamscopelimitreached) |
| Audit and configuration | [AuditRecordsLost](#streamscopeauditrecordslost), [AuditOutboxFull](#streamscopeauditoutboxfull), [AuditDeliveryLate](#streamscopeauditdeliverylate), [AuditRowsRefused](#streamscopeauditrowsrefused), [ConfigSyncStale](#streamscopeconfigsyncstale), [ConfigRefused](#streamscopeconfigrefused) |
| Guardrail | [GuardrailScansUnread](#streamscopeguardrailscansunread) |
| Control plane | [AdminDegraded](#streamscopeadmindegraded), [AdminServerErrors](#streamscopeadminservererrors), [SignInFailuresHigh](#streamscopesigninfailureshigh), [SignInErrors](#streamscopesigninerrors) |
| Database and background jobs | [DbPoolAcquireTimeouts](#streamscopedbpoolacquiretimeouts), [WorkerFailing](#streamscopeworkerfailing), [AgentCallsFailing](#streamscopeagentcallsfailing), [DeliveriesFailing](#streamscopedeliveriesfailing), [PostgreSQL alerts](#postgresql-alerts) |
| Resources | [MemoryNearLimit](#streamscopememorynearlimit), [ProcessRestarting](#streamscopeprocessrestarting) |

##### StreamscopeGatewayAvailabilityBurn

The gateway itself fails too many requests. A provider's errors, a client's mistakes and refusals by policy do
not count. The objective is that at most 0.1 % of the requests fail this way.

| Alert | How fast it fails, compared with the objective | Over | Severity |
|---|---|---|---|
| `…BurnFast` | 14.4 times too fast, and at least 5 errors | 1 hour and 5 minutes | Critical |
| `…BurnMedium` | 6 times too fast, and at least 10 errors | 6 hours and 30 minutes | Critical |
| `…BurnSlow` | Faster than the objective, and at least 10 errors | 3 days and 6 hours | Warning |

Open **Gateway errors by reason**:

| Reason | What to do |
|---|---|
| `internal` or `unclassified` | Read the gateway log. |
| `shed`, `queue_timeout` or `gateway_saturated` | Too many requests for your models. See [CapacityShort](#streamscopecapacityshort). |
| `shutting_down` | Normal for a moment during an update. Check that it ends. |

##### StreamscopeGatewayOverheadSlow

In the last hour, more than 1 % of the requests spent over 65 ms in the gateway itself. The provider's time is
not counted. Look at **CPU cores used**: at its limit, give the gateway more CPU or add a replica. Guardrails and
transforms that read large requests also add time.

##### StreamscopeProviderFailing

More than one call in ten to this provider failed in the last 10 minutes. A call that a fallback replaced is
counted too, so your users may see nothing yet.

The label `error_type` of `gen_ai_client_inference_duration_seconds` says why:

| `error_type` | What to do |
|---|---|
| `401`, `403` | The provider refuses your key. Replace it in the console. |
| `402`, `429` | Your account has no credit, or its quota is used. Raise the quota, or send a part of the traffic to another provider. |
| `500`, `502`, `503`, `504`, `529` | The provider has a problem. Look at its status page. |
| `timeout`, `connection_error` | The gateway gets no answer. Check the network, or your own inference server. |

##### StreamscopeUpstreamBreakersOpen

A server did not answer several times, so the gateway sends it no more requests for a while. It tries again by
itself. The console's server pages and its notifications name the server. Check that server.

##### StreamscopeCapacityShort

For 10 minutes, more than 5 % of the model requests were refused because every server was busy or the gateway was
full, or the slowest 5 % waited more than 30 seconds for a free server. A request that a fallback answered is not
counted as refused.

Open **Wait for a free slot** and **Refused by the queue**. The reason says what to do:

| Reason | What to do |
|---|---|
| Shed, Timed out | Every server was busy. Add a server, or send a part of the traffic to another model. If the inference servers still have room, raise their concurrency limit in the console. |
| Saturated | The gateway already keeps as many waiting requests as it may. Add a server. If the servers still have room, add a gateway replica. |

##### StreamscopeLimitReached

A gateway met one of its own limits more than five times in 15 minutes. These limits protect its memory.

| `limit` | What happened | What to do |
|---|---|---|
| `request_memory` | Active requests used the memory for request bodies. New ones got HTTP 429 and may try again. | Give the gateway more memory, or add a replica. |
| `request_too_large` | One request alone needs more memory than a gateway may use for it (HTTP 413). | Make the request smaller, or give the gateway more memory. Another replica does not help. |
| `web_fetch_memory` | Web pages used the memory for page reading. | Raise `WEB_FETCH_MEMORY_MIB`, within the gateway's memory. |
| `mcp_sessions` | The gateway remembers as many MCP sessions as it may. Calls still work, some slower. | Raise `MCP_SESSION_MAX_ENTRIES` under **Settings → System** and restart each gateway. |
| `run_code` | A model's program found no free place, or was stopped for memory. | See [Memory for models' programs](#memory-for-models-programs). If memory is free, one person runs many programs: find them in **Requests**, tool `run_code`. |
| `conversations` | The gateway remembers as many recent conversations as it may. A long pause can start a new session in the console. | Give the gateway more memory, or add a replica. |
| `audit_queue` | Audit records arrive faster than the disk takes them. Requests wait. | Use a faster disk, or add a replica. |

##### StreamscopeAuditRecordsLost

**These records will never reach the console.** The label `cause` says why.

| `cause` | What happened | What to do |
|---|---|---|
| `buffer_full` | The audit buffer on disk is full (`EDGE_OUTBOX_MAX_MB`). | Find out why records do not leave: [AuditDeliveryLate](#streamscopeauditdeliverylate). |
| `queue_full` | `AUDIT_FAIL_MODE` is `open`, and the disk is too slow. | Use a faster disk, add a replica, or set `closed`. See [When records arrive too fast](#how-audit-records-travel). |

##### StreamscopeAuditOutboxFull

The gateway's audit buffer is more than 95 % full. When it is full, the oldest records are lost. Find out why
records do not leave: [AuditDeliveryLate](#streamscopeauditdeliverylate). To win time, raise
`EDGE_OUTBOX_MAX_MB`.

##### StreamscopeAuditDeliveryLate

The oldest audit record on this gateway has waited more than 15 minutes. Nothing is lost yet.

1. Is the control plane healthy? See [AdminDegraded](#streamscopeadmindegraded).
2. Can the gateway reach it? Its log has a warning for each failed contact.
3. If both are good, the control plane may refuse the records: see
   [AuditRowsRefused](#streamscopeauditrowsrefused).

##### StreamscopeAuditRowsRefused

The control plane could not store audit rows. The console's notifications name what a gateway sent and was
refused.

For a change or a sign-in in the console or the portal, the admin API tries for one minute before it gives up:

1. Check the [database](#streamscopedbpoolacquiretimeouts).
2. Search the admin API log for `audit row lost`. Each line gives the reason and the request ID.
3. To know who sent the request, look for this ID in your reverse proxy's log.

##### StreamscopeConfigSyncStale

For more than five minutes, this gateway did not have the current configuration. **It may still accept a revoked
key, or send requests to a provider you removed.** Check that the admin API runs and that the gateway can reach
it. The gateway log has a warning for each failed contact. See
[If the control plane is unreachable](#if-the-control-plane-is-unreachable).

##### StreamscopeConfigRefused

The gateway received a part of the configuration that it cannot read, and does not apply it. Its log names the
part. This can happen during an update, while the gateway is older than the admin API: complete the update, and
check that the alert ends.

##### StreamscopeSecretStoreFailing

For 10 minutes, this gateway could not read some secrets again from a [secret store](#secret-stores). It uses the
last value of each for a day. After that, or if it never had a value, the requests that need the secret are
refused.

1. The gateway log has one line for each secret: the store, the path and the reason.
2. In the console, open **Settings → Secret stores**. It shows the stores that do not answer, and why.
3. If the reason is the sign-in, check the credential of the gateway in the store. If it is the address, check
   **Settings → Egress**.

##### StreamscopeGuardrailScansUnread

For 10 minutes, more than one guardrail check in ten got no answer. Those messages went to the model unchecked,
or were withheld if the guardrail profile says so.

1. In the console, open **Dashboard → Guardrail** to see which detector could not check, and why.
2. For a classifier, open **Governance → Guardrail → Definitions** and press **Test** on its card. It shows the
   error, or how long 8 KB of text takes. "Too old: upgrade it" means that the classifier extension must be
   [upgraded](#extensions-web-search-and-the-prompt-injection-classifier).
3. For a slow classifier, run it on a GPU or add replicas. A classifier on a CPU is for tests only.

##### StreamscopeMetricsAbsent

For 10 minutes, no gateway (`StreamscopeGatewayMetricsAbsent`) or no admin API
(`StreamscopeAdminMetricsAbsent`) reported.

1. Is the service running?
2. Can your monitoring system read it? Check `METRICS_ALLOW` on a VM or Docker, or
   `metrics.scrapeNamespaceSelector` on Kubernetes.

In Zabbix, the alert is for one replica: check that host and its metrics address.

##### StreamscopeReplicaDown

One replica stopped answering 5 minutes ago. The others still serve. Read its log, or check its host. If you
removed it on purpose, the alert ends when it leaves your scrape configuration, or after 6 hours.

##### StreamscopeAdminDegraded

An admin API replica started, but a start-up step failed: most often a database migration. It answers every
request with HTTP 503 and the code `migration_failed`. Open `/ready` on that replica, or read its log, for the
step that failed. `/health` still answers 200. On Kubernetes, the start-up probe can restart the container.

##### StreamscopeAdminServerErrors

For 10 minutes, more than 5 % of the admin API's answers were server errors. Read its log and check the
[database](#streamscopedbpoolacquiretimeouts).

##### StreamscopeSignInFailuresHigh

For 10 minutes, more than one sign-in a second was refused. Open the security audit in the console to see the
accounts and the addresses. Often it is a program that repeats a revoked key. If not, somebody guesses
passwords.

##### StreamscopeSignInErrors

A sign-in could not be checked. Check the [database](#streamscopedbpoolacquiretimeouts). For the method `oidc`,
check your identity provider too.

##### StreamscopeDbPoolAcquireTimeouts

Requests waited for a database connection and got none. Open **Connections in use**:

| What you see | What to do |
|---|---|
| In use is at the maximum | A slow query holds the connections, or there is too much work for one replica. Look for slow queries. Add a replica where your installation allows it. |
| In use is low | The database does not answer. Check it and the network. |

##### StreamscopeWorkerFailing

A background job has not succeeded for three times its own interval: it fails each time, or it does not run.
Search the admin API log for the name of the job.

| Job | What stops when it fails | Its interval |
|---|---|---|
| `retention` | Old data is not deleted: the disk fills. | `RETENTION_CYCLE_INTERVAL_SECS` |
| `usage_janitor` | Old usage counters are not deleted. | `USAGE_JANITOR_INTERVAL_SECS` |
| `alerts` | Notifications are not sent. | `ALERT_DISPATCH_INTERVAL_SECS` |
| `export` | Sessions and security events are not exported. | `EXPORT_INTERVAL_SECS` |
| `agent` | The experts do not read sessions. | Set by each organisation |
| `model_autosync` | New models of your providers do not appear. | Set in the console |
| `idp_keys` | The sign-in keys of your identity provider are not refreshed. | Fixed |
| `mcp_oauth_cleanup` | Expired sign-ins are not deleted. | Fixed |
| `reseal` | After you [changed `ENCRYPTION_KEY`](#changing-encryption_key), stored credentials stay under the old key: do not finish the change. | Fixed, only during a change |

A long run, such as the first clean-up of old data, can last more than three intervals.

##### StreamscopeAgentCallsFailing

In the last hour, more than half of the experts' calls to their model failed, so sessions are not analysed. Check
the model of each expert profile, and that the gateway has a route to it.

##### StreamscopeDeliveriesFailing

In the last hour, notifications, sessions or security events were given up after 24 hours of attempts.

- **Notifications.** Ask the organisation's administrator to open **Settings → Notifications**. It shows the last error
  of each channel. If the address is private, add it under **Settings → Egress → Notification channels**.
- **Exports.** Ask the organisation's administrator to open **Session export**. It shows the last error of each
  destination:

| Error | What to do |
|---|---|
| refused by the gateway's outbound rules | Add the private address under **Settings → Egress → Session export**. |
| does not answer, or the connection failed | Check the destination, the network and its certificate. |
| HTTP 401 or 403 | Enter the destination's key again. |
| HTTP 400, 413, 415 or 422 | The destination does not accept OTLP protobuf of this size. Check its address and its limits. |
| over the 16 MiB limit | Use the content level **Metadata** in the rule. |

Then click **Retry failed** on the destination.

##### StreamscopeMemoryNearLimit

A process has used more than 90 % of its container's memory for 10 minutes. Above the limit, the container is
killed. Give it more memory, or add a replica. To see which part of the gateway holds the memory, read its
[debug page](#the-debug-page).

##### StreamscopeProcessRestarting

A gateway or an admin API started at least twice in an hour. Read its log. On Kubernetes, look at the last state
of the pod: `OOMKilled` means that it needs more memory.

##### PostgreSQL alerts

Start with the tile **Database waits failed** and the chart **Connections in use**: they work on every
installation. The database's own metrics need an exporter.

- **VM and Docker.** The internal database has no metrics of its own.
- **Kubernetes with `cnpg`.** Each CloudNativePG instance has an exporter. Set
  `postgres.cnpg.monitoring.enablePodMonitor: true`, and in `podMonitorLabels` the labels that your Prometheus
  selects.
- **Kubernetes with `external`.** Use your provider's monitoring, or run the Prometheus community's
  `postgres_exporter` with a database role of its own:

  ```sql
  CREATE ROLE streamscope_monitor LOGIN PASSWORD '<strong-password>';
  GRANT pg_monitor TO streamscope_monitor;
  ```

  Give the exporter `DATA_SOURCE_URI=<host>:5432/streamscope`, `DATA_SOURCE_USER=streamscope_monitor` and the
  password in `DATA_SOURCE_PASS_FILE`.

Without its exporter, a group of alerts is silent.

| Alert | What happened | What to do |
|---|---|---|
| `CnpgInstanceDown`, `PostgresDown` (critical) | The database does not answer its exporter. | Check the database. |
| `CnpgConnectionsNearMax`, `PostgresConnectionsNearMax` | More than 80 % of `max_connections` are used. | Check that the number of admin API replicas fits the database. |
| `CnpgReplicationLag` | A standby is more than 30 seconds behind. A failover now would lose data. | Check the standby and its disk. |
| `CnpgArchivingFailing` | The database log does not reach the backup store. A restore to a chosen time is at risk. | Check the store and its key. |
| `CnpgXidAgeHigh` | Clean-up inside the database is far behind. | Look for a transaction that never ends, and check autovacuum. |

#### Write your own queries

`metrics.json` in the monitoring documentation lists every metric with its type, unit and labels. Counters and
histograms grow from the start of the process: use `rate()`, `increase()` and `histogram_quantile()` over a time.

**OpenTelemetry names.** Calls to providers and MCP requests follow the OpenTelemetry conventions for generative
AI, so other tools know them. These conventions are still in development and can change.

| What to measure | Metric |
|---|---|
| Calls to a provider: how many, how long, which errors | `gen_ai_client_inference_duration_seconds`, `gen_ai_client_embeddings_duration_seconds` |
| Start and speed of a streamed answer | `gen_ai_client_inference_time_to_first_chunk_seconds`, `gen_ai_client_inference_time_per_output_chunk_seconds` |
| Tokens | `gen_ai_client_inference_usage_input_tokens_total`, `gen_ai_client_inference_usage_output_tokens_total` |
| MCP requests | `mcp_server_operation_duration_seconds` |

The label `error_type` is absent when the call succeeded. A provider call is one provider that a request was sent
to:

- With a fallback, one request can be two calls.
- When the gateway searches the web for the model, each answer of the model is one call.
- A retry at the same address is a part of the same call. It makes the call longer.
- A refusal (`401`, `402`, `403` or `429`) of a user's own provider key is not counted. It is not a problem of your
  installation.

**How requests end.** `streamscope_proxy_request_outcomes_total` counts each request once, when it ends.

| Label | How to read it |
|---|---|
| `surface` | `llm` (model protocols), `media` (embeddings, audio, images, video), `mcp`, `a2a` |
| `class` | The HTTP status class that the client got. `other`: the client left before a status |
| `origin` | `none` (served), `gateway` (refused or failed in the gateway), `upstream` (the provider or the server failed), `client` (a wrong request, or the client left) |
| `reason` | The reason, as in the console's audit |

An MCP or A2A request can fail with HTTP 200. Read `origin` and `reason`, not only `class`.

**Example.** The share of the requests that did not succeed, for each surface:

```text
sum by (surface) (rate(streamscope_proxy_request_outcomes_total{origin!="none"}[5m]))
/
sum by (surface) (rate(streamscope_proxy_request_outcomes_total[5m]))
```

#### How audit records travel

Each gateway puts its audit records in a queue in memory, writes them to a buffer on its disk, and sends them to
the control plane from there. If the control plane does not answer, the buffer fills, up to `EDGE_OUTBOX_MAX_MB`.
Then the oldest records are lost.

If records arrive faster than the disk takes them, the queue fills first. Choose what happens then with
`AUDIT_FAIL_MODE` under **Settings → System**, and restart each gateway:

| `AUDIT_FAIL_MODE` | When the queue is full | Choose it when |
|---|---|---|
| `closed` (default) | New requests wait. No record is lost here. If the disk stops, the gateway stops serving. | The audit trail must be complete. |
| `open` | Requests do not wait. Their records are dropped and counted. | Serving matters more than a complete audit trail. |

In both modes, records in the queue use request memory. A disk that stops can therefore leave no memory for new
requests, and the gateway answers HTTP 429.

**Requests without a valid key.** Anyone who can reach the gateway can send them, so they must not push out other
records. Each gateway records the first 600, then one a second, and writes a warning to its log. All are refused
and counted. To stop a flood earlier, limit requests by address in your load balancer or firewall.

#### If the control plane is unreachable

Gateways keep serving with the last configuration they received. A revoked key or a removed provider takes effect
only when the contact is back. Gateways on a VM or Docker can restart from their copy on disk. On Kubernetes, a
container can do so inside its pod, but a new pod waits for the control plane.

#### The debug page

**The idea.** `/metrics` has only what the alerts and the dashboard use. `/metrics/debug`, on the same port, has
the inside of each service: the memory each part of the gateway holds, what it learned about your inference
servers, its MCP sessions and connections. Read it to size a gateway, or when support asks for it.

```sh
curl https://<metrics-gateway-host>/metrics/debug
```

Do not build alerts on it: its names can change in any release.

---

## F. Kubernetes deployment

Use `ssai-stow k8s` to install and manage the Helm chart. You can scale the gateway and
control plane across pods. Your Ingress controller terminates TLS with certificates from
cert-manager.

Choose where to run PostgreSQL before you install. The database platform handles backups,
high availability and storage. See [Backups, HA, and scaling](#backups-ha-and-scaling).

### What you need

- **Kubernetes 1.27 or later**, `kubectl` and Helm 3.14 or later. Check your current context before
  you start. The installer uses your local tools and that context unless you supply `--kube-context`.
- **Docker** on the machine you install from, to fetch the installer (§ A).
- **PostgreSQL 18 or later**, reachable from the cluster. Use a managed service such as Amazon RDS,
  Google Cloud SQL or AlloyDB, or choose CloudNativePG for in-cluster high availability. Use a single
  database pod only for evaluation.

  On a shared server, set `idle_in_transaction_session_timeout` for other applications' roles. Expert
  analysis reads only data written before the oldest open transaction on the entire PostgreSQL server.
  Even another application's `idle in transaction` session can delay analysis until that
  transaction ends.
- An **Ingress controller** such as ingress-nginx and **cert-manager** with an issuer such as a Let's
  Encrypt `ClusterIssuer`.
- **DNS records** for the console and gateway. By default the API shares the console origin. Add a
  third record if you set `hostnames.adminApi`.

The installer fetches the chart and pins each image by digest. You need a pull Secret only for a
mirror that requires sign-in.

### Step 1 — Prepare the database

Set `postgres.mode` to one of the following values. Complete only the preparation for that mode.

| Mode | Use it for | Backups / HA | Prep before install |
|---|---|---|---|
| `external` *(default, recommended)* | a **managed Postgres outside the cluster** (RDS, Cloud SQL, AlloyDB, or any PostgreSQL 18+) | owned by the managed provider | create the database and the roles (below) |
| `cnpg` | **in-cluster high availability** via the CloudNativePG operator (a multi-instance Postgres cluster) | owned by CloudNativePG | install the CloudNativePG operator (below) |
| `embedded` | **evaluation only** — a single Postgres pod, no high availability | none — do not run production data on it | nothing — the chart provisions it |

Every deployment uses two roles that can sign in and three roles that cannot.

| Role | When | Privilege |
|---|---|---|
| migration role | startup only — runs schema migrations | owns the schema, installs the `pg_trgm` and `btree_gin` extensions (a **non-superuser** is sufficient on managed Postgres) |
| `streamscope_app` | runtime | least-privilege, row-level-security enforced — **no superuser, ever** |
| `streamscope_global`, `streamscope_ingest` | runtime, one transaction at a time | granted to `streamscope_app` so it can switch to them, **never inherited** |
| `streamscope_lookup` | never logs in | granted to the **migration role only** — never to `streamscope_app` |

**Connect directly or use session pooling.** Set `DATABASE_URL` to the database endpoint or a session
pooler such as PgBouncer with `pool_mode = session`.

Streamscope keeps the tenant and role on each connection. Transaction pooling can hand the same
connection to another client between transactions. **This can expose one tenant's data to another.**
Avoid `pool_mode = transaction`, managed transaction poolers and RDS Proxy multiplexing. RDS Proxy
is safe here only while every connection stays pinned. Use the database endpoint if you cannot
guarantee that.

**Check the grants exactly.** Startup fails if any of the three roles is missing or `streamscope_app`
inherits its privileges. A plain `GRANT` inherits by default. Check indirect grants through other
roles too.

**Managed PostgreSQL (`external`).** Ask the database administrator to run the following setup once.
Replace `<migration_role>` with the login your automation uses for migrations. You can use the
existing owner, such as the RDS master user or a Cloud SQL user, or create a dedicated login. The
grants below do not require superuser privileges for that role.

```sql
-- 1. Create an empty database with Streamscope's locale (the database both connection URLs you
--    give the installer name). A database's locale is fixed when it is created: one made
--    without these clauses (your provider's default) is refused.
CREATE DATABASE streamscope
  ENCODING 'UTF8' LOCALE_PROVIDER builtin BUILTIN_LOCALE 'PG_UNICODE_FAST'
  LC_COLLATE 'C' LC_CTYPE 'C.UTF-8' TEMPLATE template0;

-- 2. Connected to that database, set up the roles:
CREATE ROLE streamscope_app LOGIN PASSWORD '<strong-password>' NOBYPASSRLS;  -- runtime role
CREATE ROLE streamscope_global NOLOGIN;
CREATE ROLE streamscope_ingest NOLOGIN;
CREATE ROLE streamscope_lookup NOLOGIN;
GRANT streamscope_global TO streamscope_app WITH INHERIT FALSE, SET TRUE;  -- switch-to only
GRANT streamscope_ingest TO streamscope_app WITH INHERIT FALSE, SET TRUE;  -- switch-to only
GRANT streamscope_app    TO <migration_role>;  -- lets migrations hand table ownership to the app role
GRANT streamscope_lookup TO <migration_role>;  -- lets migrations hand the lookup functions to it
ALTER SCHEMA public OWNER TO <migration_role>;     -- (or grant CREATE on the schema)
GRANT CREATE ON DATABASE streamscope TO <migration_role>; -- to install the trusted pg_trgm and btree_gin extensions
```

Streamscope checks for PostgreSQL 18 or later and the locale shown above. A different locale can
change search and case-insensitive matching for accented and non-Latin letters. Startup stops if the
version or locale is wrong. The first migration also names any missing role or grant.

The chart leaves the existing runtime role and password alone. Neither migration nor runtime requires
`SUPERUSER`. In step 3, supply both connection strings.

- `MIGRATION_DATABASE_URL` = `postgres://<migration_role>:<pw>@<db-host>:5432/streamscope`
- `DATABASE_URL` = `postgres://streamscope_app:<pw>@<db-host>:5432/streamscope`

**Allow enough connections.** Reserve up to 32 connections per control plane replica in
`max_connections`. Each replica uses 30 pooled connections, one for notifications and one for startup
migrations. Count both old and new replicas during rolling updates. Add capacity for your own tools.
Gateways open no database connections.

**Choose TLS settings for both URLs.** Most managed databases require encryption. The default `prefer`
uses TLS when offered but does not verify the certificate. If the handshake fails or `pg_hba.conf`
allows only `hostnossl` for this role, the control API cannot start. Unlike `psql`, it does not retry
in plain text. `sslmode=disable` connects without encryption.

| URL | Recommended option | What it checks |
|---|---|---|
| `DATABASE_URL` | `?sslmode=verify-full` | Encrypts traffic and verifies the certificate and server name. |
| `MIGRATION_DATABASE_URL` | `?sslmode=require` | Encrypts traffic without verifying the server. The installer also uses `psql` for schema checks. It expects a CA file path and has no CA file in its pod, so `verify-full` fails there. |

For the runtime URL, the default trust list comes from Mozilla. To add a private provider CA such as
Amazon RDS or Cloud SQL, append `&sslrootcert=` followed by the percent-encoded PEM certificate
itself. The container has no local CA file. This extends the Mozilla list.

Encode the certificate with
`python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(open(sys.argv[1]).read(), safe=""))' ca.pem`.
A literal `+` would become a space and break the certificate.

**In-cluster high availability (`cnpg`).** Install the [CloudNativePG
operator](https://cloudnative-pg.io) once. Use version 1.27.1 or later for PostgreSQL 18. For example,
use `kubectl apply -f` with the operator's release manifest.

CloudNativePG creates the database with the release's PostgreSQL version and required locale. It
creates the migration and `streamscope_app` logins with installer-generated passwords and grants the
three non-login roles. You need no existing roles, connection strings or superuser account.

For backups, install the [Barman Cloud Plugin](https://cloudnative-pg.io/plugin-barman-cloud/)
alongside the operator. It requires cert-manager.

**Evaluation (`embedded`).** No preparation is needed. The chart starts one PostgreSQL pod with
generated passwords. There is no high availability. Keep production data off this database.

### Step 2 — Write your values

Save your choices in `values.yaml`. Start with this example and adapt the hostnames,
TLS issuer, database mode and scaling settings to your cluster.

```yaml
hostnames:
  adminUi: admin.example.com          # the console
  proxy: gateway.example.com          # the gateway
ingress:
  className: nginx
  tls:
    certManager:
      issuerName: letsencrypt-prod    # your cert-manager (Cluster)Issuer
      issuerKind: ClusterIssuer
postgres:
  mode: external                      # external | cnpg | embedded
proxy:
  autoscaling: { enabled: true, minReplicas: 2, maxReplicas: 10 }
```

Keep secrets out of this file. In step 3 the installer combines generated secrets and your answers in
a Kubernetes Secret for the release.

Connect [web search and classifier
extensions](#extensions-web-search-and-the-prompt-injection-classifier) in the console.

**Check your certificate issuer.** cert-manager requests RSA-3072 keys (CNSA 1.0) for each hostname. A
release that changes the key reissues certificates once automatically. If a Vault PKI role or private
CA permits only RSA-2048, check `kubectl describe certificaterequest`. Allow RSA-3072 before the
existing certificate expires.

Configure TLS versions, ciphers and key exchanges on the controller. For CNSA 1.0, offer TLS 1.2 and
1.3, ECDHE-AES-GCM suites, `X25519MLKEM768` (post-quantum), `secp384r1` and controller defaults for
older clients. Removing X25519 or P-256 can exclude clients that offer only those options. For
ingress-nginx, use `ssl-protocols`, `ssl-ciphers` and `ssl-ecdh-curve` in its ConfigMap.

**Check browser trust before enabling HSTS.** When Ingress terminates TLS it sends
`Strict-Transport-Security`. With a private CA, set `ingress.hsts.enabled: false`. Otherwise
browsers that do not trust the CA cannot bypass the warning. A stored HSTS policy can outlast the
deployment.

The annotation targets ingress-nginx. With another controller, disable it and supply your controller's
equivalent under `ingress.annotations`.

**Allow enough time for queued requests.** A request waiting for capacity sends no data for up to
`QOS_QUEUE_TTL_MAX_MS` (nine minutes by default). The ingress-nginx default of 60 seconds can cause
HTTP 504. The chart sets read and send timeouts to 900 seconds (15 minutes) with
`ingress.proxyTimeoutSeconds`.

Keep the timeout above the longest queue wait plus your longest answer. Matching `ingress.annotations`
take precedence. Set equivalent annotations for other controllers. One Ingress handles the gateway,
console and optional API host, so they share the timeouts.

### Step 3 — Install with `ssai-stow`

```bash
sh streamscopeai.sh k8s install --values values.yaml [--namespace streamscopeai] [--release streamscopeai]
```

In a terminal, the installer asks for the platform administrator, the organisation and its
administrator. In `external` mode it also asks for both database URLs. It hides secret values
as you type.

For an unattended install, use `--no-input` with `--answers FILE` or `--set KEY=VALUE`.
Store the answers as a YAML map (`KEY: value`) and restrict file permissions to `0600`.

The installer completes three steps.

1. It creates the namespace if needed and applies `<release>-stowage`. This Secret contains the
   generated secrets and your answers. If it already exists, the installer reuses the values without
   prompting or regenerating them.
2. It runs `helm upgrade --install` with images pinned by digest and applies your `--values`. It
   waits for readiness (`--timeout` defaults to 10m). If the release fails to become ready in time,
   Helm rolls it back.
3. It runs the `<release>-stowage` provisioning Job. The Job creates the platform administrator,
   organisation and organisation administrator. It stores their generated passwords, operator key and
   organisation key in `<release>-stowage-provision`. Later runs reuse them.

**Retrieve the credentials.** The installer prints credential names only. Passwords and keys do not appear in pod
logs. For the platform password, run
`kubectl -n <ns> get secret <release>-stowage-provision -o jsonpath='{.data.SETUP_ADMIN_PASSWORD}' | base64 -d`.

The Job runs again after `k8s upgrade` and `k8s reset-db`. The installer copies its log to the
output and deletes the completed Job. To install without provisioning, use `--no-provision`.

If provisioning fails, the release keeps running. Follow the error message and retry with
`ssai-stow k8s provision`. Use `--set KEY=VALUE` to supply or correct a value. `--set KEY=`
clears it. The installer generates a replacement only when creating an account.

**Check installer permissions.** In addition to Helm's permissions for the chart, the installer checks
these grants before making changes.

| Resource | Required actions |
|---|---|
| `jobs` | create, get, list, watch, delete |
| `pods` | get, list, watch |
| `pods/log` and `configmaps` | get |
| `serviceaccounts`, `roles` and `rolebindings` | create, patch |
| `secrets` | get, create, patch |

**Optional network tuning.** Run `ssai-stow k8s tune` to inspect the node settings and required
kubelet configuration. Without `--unsafe-sysctls` the pods use cluster defaults.

On `k8s install` or `k8s upgrade`, this flag adjusts listen queues, latency and MTU probing for
the gateway, API, console and embedded database. It does not change CloudNativePG pods. Each kubelet
must allow these settings through `--allowed-unsafe-sysctls`. The namespace must permit them at the
`privileged` Pod Security level. The installer rejects an incompatible namespace.

Use `--dry-run` to check the plan without changing anything. It prints proposed Secret additions with
sensitive values hidden, the values file and the Helm command. For a
[mirror](#sites-without-internet), use `--image-registry` and `--registry-ca`.

Readiness probes keep each component out of service until it can accept requests. After rollout, point
DNS at the Ingress address. Sign in at `https://<console-host>/system` as platform administrator. For
tenants, providers and OIDC automation, use an [operator key](#automating-the-admin-api-operator-key).

**Keep an encrypted copy of the release secrets outside the cluster.** Without the original
`ENCRYPTION_KEY`, a restored database cannot decrypt provider credentials. Export to your age public
key using the same format as VM and Docker.

```bash
ssai-stow k8s secrets export --namespace <ns> --recipient age1… -o streamscope-secrets.age
```

The export includes generated secrets, secret inputs and administrator credentials. It excludes the
registry login. Export again after moving to 2026.12.15 or later. Those exports also include other
inputs, TLS mode and any `byo` certificate, key, CA and client CA.

**Restore on a new cluster.** Supply the decrypted file at first installation with `--secrets FILE`
or `-` for standard input. This also works for other deployment types. `k8s install --secrets`
refuses an existing release Secret. Restore the original database before running `k8s provision`
explicitly.

If installing on 2026.11.89 or later from an older export, add `export: true` at the top level
first. See [recovery scenario 6](#recovery-playbook-appliance).

### Step 4 — Verify the install

On a fresh install, the admin API applies database migrations before it starts listening.
You may see `Pending` or `NotReady` until the startup probe succeeds at `/ready`.
The gateway becomes ready after it gets its configuration from a ready admin API.

Deployment names follow `<release>-streamscopeai-<component>`. For example, with the default
release name, the admin API is `streamscopeai-streamscopeai-admin-api`.

| # | Check | Pass criteria |
|---|---|---|
| 1 | `ssai-stow k8s status` | the release, version and channel; helm reports `deployed` |
| 2 | `kubectl -n <ns> get pods -l app.kubernetes.io/instance=<release>` | all pods `Running`/`Ready`, no `CrashLoopBackOff` |
| 3 | `curl -I https://<console-host>/` | a redirect to the portal, valid cert from your issuer |
| 4 | Browser → `https://<console-host>/admin` → sign in | lands on the dashboard |

If a pod stays `Running` without becoming `Ready`, check [its logs](#day-2--diagnostics--recovery). A
failed migration makes `/ready` return HTTP 503 with `error.code` set to `migration_failed`.
The pod receives no traffic. The chart checks `/ready` every five seconds during startup.
After 60 consecutive failures (about five minutes), Kubernetes restarts the container.
The liveness probe on `/health` only begins after the startup probe succeeds.

### Day-2 — Upgrade & rollback

**Before upgrading**, check that gateways have delivered their buffered audit records.
A rollout replaces their temporary storage. Prepare a database restore point. Read every changelog between your
version and the target. Complete the steps marked **BREAKING**. Use the installer for both upgrades
and rollbacks.

The chart has no backup of its own. Choose the procedure for your database.

| Database | What to do |
|---|---|
| Managed | Take a snapshot with your provider. |
| `cnpg` | Run `kubectl cnpg backup -n <ns> <release>-streamscopeai-postgres --method=plugin --plugin-name=barman-cloud.cloudnative-pg.io`. Wait for `kubectl -n <ns> get backups` to show completion. |

```bash
# Is a newer release out? The one `upgrade --version` would move to, with its changelog
# (read from the install's registry, signed by what the install trusts; --json for a script).
sh streamscopeai.sh k8s updates [--channel C] [--version V]
# Upgrade to a named release (fetches that release's installer and runs its upgrade).
sh streamscopeai.sh k8s upgrade --version <release> [--values values.yaml]
# Or, with the new release's own installer:
sh streamscopeai.sh k8s upgrade [--values values.yaml]
# Replace recorded install answers (a secret one included) from a file, restarting what reads them:
# `project: streamscopeai` and `inputs` of `KEY: value` (a `tls` section is left out: the ingress owns TLS).
sh streamscopeai.sh k8s upgrade --given answers-given.yaml

# Roll back to the previous release (or name a helm revision with --revision N).
sh streamscopeai.sh k8s rollback
```

Upgrades reuse your previous values. Add `--values` to override them, including on the same release.
The installer prompts for new Secret entries and waits for readiness. The upgrade timeout defaults to
6m (`--timeout`). Helm rolls back if the pods miss that deadline.

Use `helm -n <ns> history <release>` to see available revisions. By default, `rollback`
selects the last successfully deployed revision before the current one.

**Check database compatibility.** The previous release normally ignores unfamiliar database changes.
If a changelog identifies an incompatible migration, older admin API pods report
HTTP 503 with `error.code` set to `migration_failed` and cannot become ready.
Recover from the pre-upgrade restore point.

**Rotate `AUTH_SECRET`.** Run `ssai-stow k8s secrets rotate AUTH_SECRET --stage`, then
repeat without the flag. Each pass restarts the affected pods one at a time. Follow the [waiting
period](#rotating-auth_secret) before `--finish` to avoid signing users out.

**Change `ENCRYPTION_KEY`.** The same passes with `ssai-stow k8s secrets rotate ENCRYPTION_KEY`. [Check that nothing is
left](#changing-encryption_key) before `--finish`.

### Day-2 — Diagnostics & recovery

Use `ssai-stow k8s`, `kubectl` and `helm` for diagnostics. You need no separate host daemon.
A pod can be `Running` while it is still waiting to receive traffic.

| Control plane check | What HTTP 200 means |
|---|---|
| `/health` | The process is alive. This endpoint always returns 200. |
| `/ready` | The database is reachable, gateway configuration is ready and startup has not degraded. |

If a pod is `Running` but never becomes `Ready`, you can inspect it while it receives no traffic.

```bash
ssai-stow k8s status                                                       # what the release runs, helm status
ssai-stow --version                                                        # the release this installer carries
kubectl -n <ns> get pods -l app.kubernetes.io/instance=<release>         # who is unhealthy
kubectl -n <ns> logs deploy/<release>-streamscopeai-admin-api --tail=100   # control-plane / migration logs
kubectl -n <ns> logs deploy/<release>-streamscopeai-proxy --tail=100       # gateway logs
ssai-stow k8s provision                                                    # provisioning again, its log on the terminal
helm -n <ns> history <release>                                           # revisions for rollback
```

Use the symptom to choose a recovery procedure.

1. **The upgrade failed.** Helm attempts to roll back when pods miss the readiness deadline.
   Check the release status and database compatibility before selecting an earlier revision
   with `ssai-stow k8s rollback [--revision N]`. Helm does not undo database changes.
2. **Migration failed at startup.** Check the admin API log if `/ready` returns HTTP 503
   with `error.code` set to `migration_failed`. If the container restarted, use
   `kubectl -n <ns> logs <pod> --previous` to read its previous log.

   Only the failed migration file rolls back. Earlier files may have committed. Check the
   changelog for incompatible changes before using `k8s rollback`. If the previous release
   cannot use the database, install a corrected release or recover from the pre-upgrade
   restore point with the matching release.

3. **Pods show `ImagePullBackOff`.** Check node access to `ghcr.io` through the firewall and proxy.
   For a mirror, verify `imagePullSecrets` and confirm that the nodes trust its CA.
4. **You cannot open the console or get a certificate.** Run
   `kubectl -n <ns> get ingress,certificate`. Check that Ingress has an address and DNS points
   to it. If cert-manager has not issued a certificate, check the issuer configuration.
5. **Start an evaluation again.** **This deletes the embedded database volume.**
   `ssai-stow k8s reset-db [--yes]` uninstalls the release and reinstalls it with the same
   Secret and values. Provisioning creates new passwords for the empty database. An `external`
   database stays untouched.

   With `cnpg` backups, give `postgres.cnpg.backup` a new `serverName` for the new cluster.
   CloudNativePG refuses to write into a folder containing another cluster's write-ahead log (WAL).
   The cluster stays in setup until the destination is empty. A new folder preserves your existing
   backups.
6. **You lost the database.** Keep the original release Secret. You need the same `ENCRYPTION_KEY`
   that protected the data. The chart keeps no backup of its own. Use your [database
   backups](#backups-ha-and-scaling).
   - **`external`.** Use your provider's snapshot or point-in-time restore. Both database URLs must
     reach the restored primary. Restart the control plane with
     `kubectl -n <ns> rollout restart deployment/<release>-streamscopeai-admin-api`.
   - **`cnpg`.** Confirm the backup source and choose a new archive destination before deleting
     anything. **Deleting the old cluster also deletes its volumes.** For a lost cluster, remove its
     remaining resources with
     `kubectl -n <ns> delete cluster <release>-streamscopeai-postgres`. Prepare a values
     file identifying the source store and the **new** archive folder.

     CloudNativePG refuses to archive into the old cluster's WAL folder. The chart also rejects a
     restore that reads and writes the same folder. You can reuse the name on another endpoint or in
     another store.

     ```yaml
     postgres:
       cnpg:
         recovery:
           objectStore: { … }        # the store the backups are in (the backup.objectStore you used)
           serverName: <folder>      # the lost cluster's backup.serverName (empty there: <release>-streamscopeai-postgres)
           # recoveryTarget: { targetTime: "2026-10-27 08:00:00+00" }   # a point in time; default: the latest WAL
         backup:
           serverName: <new-folder>
     ```

     Use the release that created the backup. Run
     `sh streamscopeai.sh k8s upgrade --values restore.yaml --timeout 60m`. Allow enough
     time for the restore. The cluster loads the latest base backup, replays archived WAL and
     reapplies the release passwords. The control plane reconnects automatically.

     Take an on-demand backup now. The new folder otherwise has no base backup until the next
     scheduled run. Keep `backup.serverName` for later upgrades. You can leave `recovery` in place
     because the chart reads it only during cluster creation.

### Hardening

**Check workload defaults.** Application containers run as non-root users. They drop Linux
capabilities, prevent privilege escalation and use the default seccomp profile. The root filesystem is
read-only. Each container writes to a small temporary area and receives only the secret keys it needs.
Application pods do not need a Kubernetes API token.

Use each component's `resources` to adjust CPU and memory requests and memory limits. The gateway and
admin API have no CPU limit by default. See [CPU sizing](#backups-ha-and-scaling).

**Restrict administrators.** You can accept administration only from your own networks. See
[Limit where administrators connect from](#limit-where-administrators-connect-from).

**Restrict network access.** First confirm that your cluster network plugin enforces NetworkPolicy.
Calico, Cilium and equivalent controllers can enforce it. If your plugin ignores these rules, enabling
them offers no protection.

Set `networkPolicy.enabled: true` to deny traffic by default. Check the following exceptions.

| Traffic | What to allow |
|---|---|
| Public requests | Route through the Ingress controller in `networkPolicy.ingressNamespace`. |
| Control API and database | Allow the internal callers that need the API. Only the control API needs the embedded database. |
| Outbound connections | DNS, database and web ports are allowed. Add other upstream ports in `networkPolicy.extraEgress`. |
| Prometheus | The metrics port starts closed. Set `metrics.scrapeNamespaceSelector` for your monitoring namespace. |

**Protect traffic between nodes.** Gateway connections to the control API and control API connections
to `embedded` PostgreSQL use the cluster network without TLS. With `cnpg`, database traffic is
encrypted without certificate verification. With `external`, the URL's `sslmode` controls TLS. If
traffic crosses untrusted machines, enable network encryption such as WireGuard with Cilium or Calico,
or IPsec.

### Backups, HA, and scaling

- **Configure backups on the database platform.** It handles backups, failover and storage growth. The
  chart has no separate backup job. With `external`, configure these through your provider. With
  `cnpg`, install the Barman Cloud Plugin from step 1. This example uses your object store for
  continuous WAL archiving and a nightly base backup.

  ```yaml
  postgres:
    mode: cnpg
    cnpg:
      backup:
        objectStore:                    # the plugin's ObjectStore spec, passed through as is
          configuration:
            destinationPath: s3://my-bucket/streamscope/
            s3Credentials:              # a Secret you create in the release's namespace
              accessKeyId:     { name: streamscope-backup, key: ACCESS_KEY_ID }
              secretAccessKey: { name: streamscope-backup, key: ACCESS_SECRET_KEY }
            wal: { compression: gzip }
          retentionPolicy: "30d"
        schedule: "0 0 3 * * *"         # base backups; six fields, seconds first
  ```

  `objectStore` supports the plugin's providers, including S3 and compatible stores, Azure Blob and
  Google Cloud Storage. You can use workload identity instead of a key Secret. See the plugin
  documentation.

  The first base backup starts when you enable backups. Check progress with
  `kubectl -n <ns> get backups`. Keep the step 3 secrets export with your backups. Without its
  `ENCRYPTION_KEY`, you cannot read encrypted credentials after
  [recovery](#day-2--diagnostics--recovery).
- **Choose how to handle a primary failure.**
  - **`external`.** Enable provider high availability, for example RDS Multi-AZ, Cloud SQL high
    availability or AlloyDB's primary instance. Both URLs must point to the **current primary**. Every
    connection needs write access. Avoid reader endpoints and prefer synchronous replication.
  - **`cnpg`.** `postgres.cnpg.instances` defaults to three, one primary and two streaming standbys.
    CloudNativePG promotes a standby on failure or requested switchover. The read-write service
    follows the primary automatically. Replication is asynchronous by default.
  - **`embedded`.** Use only for evaluation. This mode has no standby, automatic failover or backup.

  **Asynchronous replication can lose data.** A failover loses transactions the standby has not
  received. This can include audit records already acknowledged and removed from gateway buffers.
- **Prepare for database downtime.** Before planned maintenance, raise `proxy.autoscaling.minReplicas`
  to the current count. Low CPU use during an outage can cause automatic scale-in. Avoid restarts,
  drains and scale-in until the database returns.

  **Gateway buffers use temporary pod storage.** Replacing a pod loses its undelivered records. During
  normal shutdown a pod attempts delivery while the control plane is available. Each gateway holds up
  to 1 GiB by default (`EDGE_OUTBOX_MAX_MB` under **Settings → System**). Above that limit, it drops
  the oldest records and logs the loss. Watch **Audit delay** on the
  [dashboard](#monitoring--prometheus-metrics).

  During failover the console, sign-in and admin API are unavailable. Existing control plane pods
  become unready. Kubernetes stops routing to them. They recover without a restart when the primary
  answers. A pod starting during an outage exits after about 90 seconds and Kubernetes retries.

  Gateways keep serving known keys with their last configuration. Each gateway enforces budgets and
  rate limits using the last fleet totals plus its own subsequent usage.
- **Scale replicas.** The gateway uses a CPU-based Horizontal Pod Autoscaler by default. You can
  enable one for the admin API. Replicas coordinate through PostgreSQL. Choose the control plane's
  `maxReplicas` so per-pod rate limits add up to the intended total. The chart uses that value in its
  calculations.
- **Size memory separately.** The autoscaler responds to CPU. Gateway and admin API pods each request
  512 MiB and have a 1 GiB memory limit. The console limit is 384 MiB. See [VM sizing](#vm-sizing) for
  measured memory per coding agent turn.
- **Size CPU per pod.** By default the chart avoids a CPU limit to reduce throttling. It sets
  `proxy.workerThreads` and `adminApi.workerThreads` to `2` each. Increase these values to use more
  CPU per pod before adding replicas. To size automatically from a CPU quota, set the thread count to
  `0` and supply `resources.limits.cpu`. Reported CPU and memory reflect container use, as in
  `kubectl top`.
- **Plan for disruptions.** Tiers with multiple replicas get a **PodDisruptionBudget** to keep at
  least one replica available during voluntary disruptions such as node drains. Soft anti-affinity
  encourages placement on separate nodes. Check actual placement before relying on it during a node
  failure.

---

## G. Docker deployment

Use Docker to evaluate Streamscope or run it on a single host. The installer starts the
gateway, console and database. It generates the secrets and creates the platform administrator,
an organisation and its administrator.

For horizontal scaling or a managed database, see [Kubernetes](#f-kubernetes-deployment).
For a self-contained system with A/B upgrades, see [the VM appliance](#b-install-the-vm-appliance).

### What you need

- **Docker with Compose 2.20 or later.** Check with `docker compose version`. The older standalone
  `docker-compose` command is unsupported.
- **Free memory.** Allow about 4 GB for the base services or 8 GB with the optional prompt-injection
  guardrail. At startup, the database, gateway and admin API receive up to 30%, 20% and 10% of host
  RAM respectively, capped at 16 GB, 8 GB and 4 GB. The base limits still apply as minimums.

  These are ceilings. The gateway and admin API use more memory under load. PostgreSQL uses a quarter
  of its share as a cache that fills as it reads data. Docker Desktop runs containers inside a VM and
  keeps the base limits, including 512 MB each for the gateway and admin API. See [Estimate
  memory](#estimate-memory-at-the-busiest-time) for the cost of simultaneous coding agent requests.
- **Release images.** Check [registry access](#what-you-need) or prepare the offline images described
  below. You need no source tree, language runtime or existing database.

### Step 1 — Install

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh && sh streamscopeai.sh
```

Enter the **platform administrator’s email**. This is the only required answer without
a default. Review the other choices before you confirm.

| Setting | Default |
|---|---|
| Installation directory | `./streamscopeai` |
| Network access | HTTP on this computer only (loopback) |
| Organisation name and short name | `Default` and `default` |
| Organisation administrator’s email | Same as the platform administrator’s email |
| Addresses allowed to scrape metrics | None |

The installer checks Docker, Compose and the ports. It writes the deployment files, generates
the encryption key, signing secret and database passwords, then pulls the images by digest.
It starts the services and waits for them to become ready.

The installer creates **two separate accounts**, each with its own password, even if they
share an email address. Only you can read `credentials.txt` in the installation directory.

When installation finishes, check the console address the installer prints. With the default
directory, run `streamscopeai/ssai-stow status` to see all the addresses.

| Service | Default address |
|---|---|
| User portal | `http://localhost:3000/` |
| Organisation console | `http://localhost:3000/admin` |
| Platform console | `http://localhost:3000/system` |
| Gateway | `http://localhost:8080/v1` |
| Admin API | `http://localhost:9090` |

**Install without prompts.** Supply `--no-input` and at least
`--set SETUP_ADMIN_EMAIL=you@example.com`. Choose how to provide the remaining answers.

| Option | What to provide |
|---|---|
| `--set KEY=VALUE` | One answer at a time |
| `--answers answers.yaml` | A YAML map of `KEY: value` entries. The optional `tls` section accepts `mode`, `cert`, `key` and `ca`. Paths are relative to the file. |
| `--given FILE` or `--given -` | The same answers and PEM material from a file or standard input |

To create the platform administrator yourself on the console setup page, add `--no-provision`.

**Choose installation options.**

| Option | What it does |
|---|---|
| `--dir D` | the install directory (default `./streamscopeai`) |
| `--tls MODE --domains …` | serve over HTTPS on real hostnames — see *Going beyond your own machine* |
| `--ports console=3100,gateway=8180,…` | loopback ports per route (`console`, `api`, `gateway`, `metrics-api`, `metrics-gateway`) |
| `--address 127.0.0.2` | another loopback address, e.g. to run two installs side by side (`::1` for IPv6) |
| `--ipv6` | IPv6 on the install's network (Docker 27 or later), so the front sees an IPv6 client's own address |
| `--registry PREFIX --registry-ca FILE` | pull from a mirror (§ A) |
| `--registry-login-file FILE\|-` | the install's own registry login (§ A) |
| `--offline` | use images already loaded on the host; no registry contact |
| `--dry-run` | print every value it would record (secrets redacted), and change nothing |

The installer checks available ports and Docker and Compose versions before downloading service images
or writing the installation. With `--offline`, it also checks that all images are present. If the
first installation fails, it removes the directory it created. Fix the problem and run the command
again.

For example, if another service uses port 3000, choose a different console port.

```bash
sh streamscopeai.sh --ports console=3100
```

**Install offline.** Prefer a [local mirror](#sites-without-internet). If you have no registry, make
an image archive on a host with the same type of Docker image store as the target. Use `docker load`
on the target. Keep the release tags, including `ghcr.io/norvexlabs/streamscopeai-front:v<version>`.
Run the installer with `--offline`. It verifies each image against the release and names any missing
image.

### Step 2 — Set up the organisation in the console

If your provider runs on a private network, allow access first. For example, for a local
vLLM or Ollama server, sign in at `http://localhost:3000/system` as the **platform administrator**.
Add the server to the `llm` list under **Settings → Egress**.

Sign in at `http://localhost:3000/admin` as the **organisation administrator**.
Use the password in `credentials.txt`. For the full walkthrough, see the [Admin Guide](ADMIN_GUIDE.md).

1. Open **Gateways → LLM** and select **+ Add server**. Enter the provider's API key or
   the address of your self-hosted server.
2. Open **Governance → Workspaces → Default**. On the **Access** tab, allow the workspace
   to use the provider.
3. Open **Auth → Service accounts** and create an account for your test, for example `trial`. Add it to the **Default**
   workspace and create a gateway key for it. People have no keys of their own in a new organisation, and
   a person's request is accepted only from the sandbox. A service account is not asked for the sandbox.

### Step 3 — Check it works

Replace the two placeholders with the key of the service account and a model name from the console.

```bash
curl http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer <the key of the service account>" \
  -H "Content-Type: application/json" \
  -d '{"model":"<a model listed in the console>","messages":[{"role":"user","content":"hello"}]}'
```

Open **Audit log** in the console. Within a second or two you should see the request, its cost, token
counts and policy decisions.

### Step 4 — Connect a coding agent or the CLI

A new organisation accepts people's tools only from the sandbox. On Linux and macOS
the sandbox works with this installation too, without HTTPS. Add yourself to the **Default** workspace, then:

```bash
curl http://localhost:3000/api/v1/cli/install.sh | sh
ssai login http://localhost:3000/portal/t/<your organisation>
ssai provision
```

On Windows, use PowerShell to install the CLI with
`irm http://localhost:3000/api/v1/cli/install.ps1 | iex`. Then run the same `login` and
`provision` commands.

The CLI discovers your settings from the console address. `provision` configures the client you choose
and gives it its own key.

Start the tool in your project folder with `ssai run`, for example `ssai run claude-code`. The [Portal
Guide](PORTAL_GUIDE.md#quick-start-your-first-session) explains each step.

### Going beyond your own machine

Plain HTTP is limited to this computer because sign-in credentials would be exposed on the network. To
give other users access, choose a [TLS mode](#tls-modes). Point DNS for all five hostnames at the host
before requesting certificates.

**Moving from loopback to TLS requires a new installation in a separate directory.** The same applies
in reverse. To switch between TLS modes, run the installer again in the existing directory.

```bash
sh streamscopeai.sh --tls acme --set STOWAGE_ACME_EMAIL=ops@example.com \
  --domains console=admin.example.com,api=api.example.com,gateway=gateway.example.com,metrics-api=metrics-api.example.com,metrics-gateway=metrics-gw.example.com
```

The front end uses port 80 for HTTP and 443 for HTTPS. Change them with `--http-port` and
`--https-port`. All routes use HTTPS and session cookies require secure connections.

To try TLS with a local certificate, choose `--tls internal`. For your own certificate, use
`--tls byo --cert … --key …`.

### Day-2 — Change settings, upgrade and roll back

Use the copy of `ssai-stow` in your installation directory. When you change settings, it
updates only the values you supply. It then starts the stack again and runs provisioning.

```bash
streamscopeai/ssai-stow status --dir ./streamscopeai                  # release, URLs, settings, services
streamscopeai/ssai-stow --version                                     # the release it carries
streamscopeai/ssai-stow describe                                      # what that release offers, no install needed
streamscopeai/ssai-stow --dir ./streamscopeai --set API_DOCS_PUBLIC=false
streamscopeai/ssai-stow --dir ./streamscopeai --ports gateway=8180
streamscopeai/ssai-stow --dir ./streamscopeai --tls byo --cert cert.pem --key key.pem
```

The installer logs changes and keeps the previous values. To undo a change, supply the old values
again. You can set `--address`, `--registry` and `--registry-ca` only during first installation. After
changing a port or domain, update its URL under **Settings → Defaults**.

**Manage services.** Use `ps` to list services and `logs <service>` to read a log. Use `restart`,
`stop` or `start <service>` for one service at a time. To run a command inside one, use
`exec <service> -- <command>`.

There is no single stop command for the whole stack. Check what each operation keeps before you
continue.

| Action | Result |
|---|---|
| `uninstall` | Removes containers and networks. Keeps the installation directory and data. |
| `streamscopeai/ssai-stow --dir ./streamscopeai` after uninstall | Starts the services on the saved data with the same accounts and keys. |
| `uninstall --data` | **Deletes the data and installation directory**, including the encryption key, other secrets, snapshots and rollback release. Copy what you need off the host first. |

**Network tuning.** Containers inherit host network settings. Installation reports differences from
the recommended `network` profile without changing the host.

1. Inspect the differences with `streamscopeai/ssai-stow tune`.
2. On a shared host, consider rerunning the installer with `--tune-profile default` for less
   aggressive settings. Use `--tune-profile release` to return to the release profile.
3. To change the host, run `tune --apply` as root and confirm. Use `--revert` to restore the
   previous settings.

**Upgrade the installation.** Read the changelog of every release up to your target before starting.
Follow the **BREAKING** instructions and schedule a short interruption. Docker runs one copy of each
service, so they restart without a rolling update.

Check the [audit buffer and session warnings](#updates--rollback) before you continue.
Use the new release's installer or specify the target version.

```bash
# Is a newer release out? The one `upgrade --version` would move to, with its changelog
# (read from the install's registry, signed by what the install trusts; --json for a script).
streamscopeai/ssai-stow updates --dir ./streamscopeai [--channel C] [--version V]
streamscopeai/ssai-stow upgrade --dir ./streamscopeai --version <release>
# or: docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh && sh streamscopeai.sh upgrade --dir ./streamscopeai
```

Replace `<release>` with a version listed by `updates` that your installer trusts. It checks the
signature and downloads the images before dumping the database to `streamscopeai/snapshots/`. It saves
the running release for rollback and carries your settings forward. Supply any new values when
prompted. The installer then starts services and runs provisioning.

**If the upgrade fails**, check for a database migration error. Each database change either finishes
or leaves its own changes unapplied. Earlier changes may already have succeeded. The deployment
reports an unhealthy state. Use the installer now in the installation directory to go back.

```bash
streamscopeai/ssai-stow rollback --dir ./streamscopeai
```

**Check the rollback result.** The previous release normally tolerates unfamiliar database changes,
including completed steps of a failed upgrade. The installer checks compatibility before changing
anything. If a migration prevents rollback, the changelog identifies it and the installer points to
the pre-upgrade snapshot, with the command that loads it.

The installer keeps the last three snapshots. To keep one for longer, copy it off the host.

**If a release starts a new database baseline**, stop and review the **BREAKING** entry. You cannot
upgrade across that boundary or roll back across it. The installer refuses before making changes,
including before writing a VM system.

**Before you reset Docker**, fetch the exact release you selected with
`docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:v<version> > streamscopeai.sh`.
Use this downloaded script for the reset. The copy in the installation directory belongs
to the existing release.

**`reset-db --new-baseline` erases the existing data.** The new release keeps installation settings,
host, keys, certificates and generated secrets. It provisions an empty database. Set up the
organisation again in the console.

| Deployment | How to start the new baseline |
|---|---|
| Docker | Check `sh streamscopeai.sh --version` before running `sh streamscopeai.sh reset-db --new-baseline --dir ./streamscopeai`. |
| VM | Run `sudo ssai-stow reset-db --new-baseline [--version V]`. The next boot into the new system changes the baseline. |
| Kubernetes with a chart-managed database | Use the new installer with `k8s reset-db --new-baseline`. |

**External PostgreSQL on Kubernetes.** The installer leaves this database untouched. Only proceed if
you intend to discard its data.

1. Take down the old release with `k8s uninstall`.
2. On the required PostgreSQL version, drop and recreate the database using `CREATE DATABASE` from
   [step 1](#step-1--prepare-the-database).
3. On the same server, the roles remain. Repeat `ALTER SCHEMA public OWNER TO …` and
   `GRANT CREATE ON DATABASE …`. On a new server, complete all of step 1.
4. Install the new release with its own installer.

**Reset the current Docker release.** `streamscopeai/ssai-stow reset-db --dir ./streamscopeai`
deletes the database and gateway buffers **without taking a dump first**. It keeps certificates,
restarts services and provisions new passwords.

**Rotate secrets.** Follow the [three signing key passes](#rotating-auth_secret) with
`streamscopeai/ssai-stow secrets rotate AUTH_SECRET --dir ./streamscopeai`. Use `--stage`
first and `--finish` last. [Change `ENCRYPTION_KEY`](#changing-encryption_key) with the same passes, and check that
nothing is left before the last one. To [replace the internal service
secret](#replacing-internal_service_secret) in one pass, run
`streamscopeai/ssai-stow secrets rotate INTERNAL_SERVICE_SECRET --dir ./streamscopeai`.

### Hardening

- **Limit access.** Keep HTTP on loopback. Use TLS for network access. You can also
  [limit where administrators connect from](#limit-where-administrators-connect-from).
- **Secure the credentials.** Move both administrator passwords, the platform operator key and
  organisation automation key from `credentials.txt` to your secret store. Then delete the file.
- **Export the secrets.** Run
  `streamscopeai/ssai-stow secrets export --dir ./streamscopeai --recipient age1…` and
  keep the encrypted export off the host. The generated encryption key lives in the installation
  directory. Once you store provider credentials, you cannot rotate it.
- **Review private destinations.** By default the platform blocks private addresses. As platform
  administrator, allow only trusted services under [Settings →
  Egress](#allow-access-to-private-services). Cloud metadata endpoints stay blocked.
- **Keep the database internal.** The installation does not publish its port. Access it through the
  deployment.

### Backups

Docker runs one database on one host. It has no standby or automatic failover. Keep backups
on another host so you can recover if you lose the database or the machine.

Use the installer in your installation directory to configure the same
[off-host backups](#backup--restore) as the VM appliance.

```bash
sudo streamscopeai/ssai-stow backup config --dir ./streamscopeai \
  --destination remote:streamscope --rclone-config rclone.conf --recipient age1… \
  [--schedule daily] [--retention-days 30] [--profile full|config]
sudo streamscopeai/ssai-stow backup verify --dir ./streamscopeai   # writes a probe file to the destination
sudo streamscopeai/ssai-stow backup run --dir ./streamscopeai      # back up now
streamscopeai/ssai-stow backup status|list --dir ./streamscopeai
sudo streamscopeai/ssai-stow restore <backup> --dir ./streamscopeai --identity key.txt
```

**Check the schedule.** Each backup encrypts the database with your age public keys as it streams to
the rclone destination. Keep the private keys with you. If the installer runs as root on a systemd
host, it sets up a dedicated timer. Elsewhere, run `backup run` yourself.

**Restore a backup.** The installer loads it into a separate database. Only a successful load replaces
the current database. The installer then starts services and runs provisioning. Each upgrade also
makes a local dump in `streamscopeai/snapshots/`.

**Keep local copies.** Run
`sudo streamscopeai/ssai-stow backup config --dir ./streamscopeai --keep-local N --recipient age1…`.
Follow [local backup instructions](#backups-kept-on-the-appliance) for `backup export`,
`backup run --output` and `restore --input`. Include `--dir` each time. Pull copies over SSH.

Docker upgrades write snapshots separately from retained backups. Check free space on both the
installation filesystem and the Docker data filesystem. The disk monitor checks only the latter.

**Encrypt the snapshots.** A snapshot is a full copy of the database, with every conversation. It is encrypted to your backup
recipients. With no recipient it is plain, only its owner can read it, and the upgrade warns you. To encrypt the next ones, set a recipient:

```bash
sudo streamscopeai/ssai-stow backup config --dir ./streamscopeai --keep-local 3 --recipient age1…
```

Do you upgrade without `sudo`? Your user must then be able to read these settings. If it cannot, the upgrade changes nothing and prints
the `sudo chown` command to run once.

**Old snapshots go away.** Each upgrade keeps the last three, and always the one that `rollback` needs. It deletes the older ones.
The upgrade that brings version 2027.1.1 also deletes older plain ones. A snapshot can hold conversations that your
retention has removed from the gateway.

**Load a snapshot.** The database becomes what it was before the upgrade, and the installed release then updates it again. When `rollback` is refused, it prints the exact
command. Give your private age key for an encrypted snapshot:

```bash
sudo streamscopeai/ssai-stow restore --dir ./streamscopeai --input streamscopeai/snapshots/<file> --identity key.txt
```

**Rebuild on another host.** Store your encrypted secrets export with your backups. Export again after
upgrading to 2026.12.15 or later. The export now also includes other installation inputs, TLS mode and
`byo` material.

1. Get the installer matching the backup, `streamscopeai-installer:v<version>` or `v<version>-r<N>`
   for a later revision.
2. Decrypt the export. For an installer from 2026.11.89 onwards and an older export, add
   `export: true` at the top level first. See [recovery scenario 6](#recovery-playbook-appliance).
3. Run `env STOWAGE_PINNED=1 sh streamscopeai.sh --secrets secrets.yaml`. Check `status`.
   The installation should wait for data without provisioning or taking a backup.
4. Restore the backup with `restore`. The new installation accepts it by its seal. For a backup or an
   export taken before 2026.12.52, [check the source first](#backup--restore), then add `--unrecorded`.

In `acme` and `dns-cloudflare` modes, the front end waits for the certificates in the backup. In
`internal` mode the exported root remains trusted by clients that trusted the old installation.

For automatic recovery from host failure, consider [Kubernetes with managed PostgreSQL or
CloudNativePG](#backups-ha-and-scaling).

**Disk space.** On hosts with root installation and systemd, the monitor checks Docker's data
filesystem every 10 minutes. Above 75% use, the platform purges the oldest audit data first. Check
`ssai-stow status` for the latest reading.

**Certificates.** With `--tls byo`, check `ssai-stow status` for the expiry date. Warnings begin
30 days before expiry. Provide the full chain or supply `--ca` if verification needs it. The installer
refuses a chain it cannot verify.

### Processor architecture

Use an **x86-64** host for production. On Apple Silicon and other ARM systems, Docker emulates the
published x86-64 images. This is slower but suitable for evaluation. The optional prompt-injection
guardrail may not run under emulation.

---

## Advanced topics

Choose the topic that matches your setup. You can skip these procedures for a local evaluation.

| When you need to | Where to start |
|---|---|
| Check the components of a signed release | [Audit a release](#audit-a-release) |
| Replace signing keys without interrupting sessions | [Rotate the signing secret](#rotating-auth_secret) |
| Supply your own certificates | [Choose a TLS mode](#tls-modes) |
| Automate VM creation | [Use OpenTofu](#creating-the-vm-with-opentofu-truenas-and-others) |
| Keep storage credentials off the VM | [Pull backups over SSH](#backups-kept-on-the-appliance) |
| Use an authentication proxy | [Protect the console and API](#browser-access-and-proxy-authentication) |
| Keep provider keys in your own secret store | [Declare a secret store](#secret-stores) |
| Accept administrators only from your networks | [Limit where administrators connect from](#limit-where-administrators-connect-from) |
| Run your own inference engines | [Configure vLLM](#h-serving-your-own-models-with-vllm) |

## H. Serving your own models with vLLM

**The idea.** Streamscope connects to vLLM as an OpenAI-compatible server. If you run
several copies of a model (replicas), the gateway sends each conversation to the same replica
unless it fails. That replica can reuse the cached beginning of the conversation (the prefix cache).

**Example.** If the model fits on one GPU and you have several GPUs, run one vLLM process
per GPU. Add each process as an **endpoint** of the same upstream server. See *Replica endpoints*
in the [Admin Guide](ADMIN_GUIDE.md).

| What you need | How to run vLLM |
|---|---|
| Higher total throughput when the model fits on one GPU | Use one replica per GPU. The gateway can see each queue separately. |
| A model too large for one GPU, one large KV cache for long contexts, or the lowest per-token latency | Use tensor parallelism (`--tensor-parallel-size`) with a fast GPU interconnect. |

Leave vLLM's internal data-parallel load balancer disabled behind the gateway. It hides the individual
workers, so the gateway cannot keep a conversation on the same worker.

### Configure the replicas

**The idea.** Give each copy of the same model a consistent identity.

**Example.** Two engines may store the same weights in different directories. Set the same
served model name on both so the gateway can route requests to either one.

The gateway treats the replicas as one model. Check the following settings on each engine.

- Set `--served-model-name <name>` to the same name everywhere. Otherwise vLLM uses the weights
  path, which can differ between hosts and make replicas appear as different models.
- Use the same weights and `--max-model-len`. If context windows differ, clients see the smallest
  window. The server page highlights the mismatch.
- For tool calls, supply `--enable-auto-tool-choice --tool-call-parser <parser>`. Without these
  flags the engine cannot serve tools. If you do not support tools, disable the model capability so
  the gateway knows.
- You can load different LoRA adapters with `--enable-lora` and `--lora-modules`. The gateway sends an
  adapter request only to replicas that list it.

**Check model discovery.** From the gateway, verify that the server credential can read
`GET /v1/models` on each replica. If the list is unavailable, the gateway assumes the endpoint
serves all the server's models. This can send requests to the wrong replica when adapters differ.

**Set the price.** vLLM provides no rates. Set the model to free or enter an internal chargeback rate.
Until you do, the model is unpriced and budgets cannot be enforced.

### Check engine metrics

**The idea.** The gateway reads engine load to decide when to send more requests.

**Example.** For a model endpoint at `https://ai.example.com/v1`, check that the gateway
can reach `https://ai.example.com/metrics`.

Open the server's **QoS** tab and select **Probe engines** to see each endpoint's response. By
default, every gateway replica polls each engine every two seconds (`QOS_METRICS_POLL_SECS`). The
dashboard uses these readings for queue length, KV cache use and throughput.

Allow gateway access to `/metrics` at the engine root, even if the configured model URL ends in `/v1`.
If the port is unreachable, turn off polling for that server on **QoS**.

### Set capacity per engine

**The idea.** Once requests queue inside vLLM, the gateway cannot choose which one runs first. Choose
**Gateway-managed** under **QoS** to keep waiting requests at the gateway.

**Example.** If an engine sustains 12 simultaneous requests and three gateway replicas send it
traffic, start with **4 requests per gateway replica** (12 ÷ 3). Adjust this when the number of
gateways changes.

- **Requests in flight per engine** limits how many requests each gateway replica can send to one
  endpoint at once. Divide the engine's sustained capacity by the number of connected gateway replicas
  shown on **QoS**. `--max-num-seqs` is an upper bound. Measure what the engine sustains. **Probe
  engines** can suggest a value after it observes a queue. Lower the limit if the queue continues to
  grow. The tab also lists vLLM settings that affect queueing.
- **Engine queue allowed** limits how many requests can wait inside the engine before the gateway
  pauses dispatch. Set `0` to pause whenever any request is waiting. All gateway replicas see the same
  engine queue. If you cannot reach `/metrics`, leave this setting unset and rely on the in-flight
  limit.

  The gateway sends the server credential as a bearer token. A plain engine ignores it. A proxy may
  reject the request if it expects another scheme or if the server has no models routed to an alias.
  Check the gateway log for the refusal.

  If an engine restarts, the port closes or the path stops responding, the gateway logs the endpoint
  when readings stop. After three polling intervals the last reading expires. The gateway then uses
  only the in-flight limit until readings resume.
- Set both values on the server to cover all replicas. Override an endpoint on its own row if its
  capacity differs.

### Set timeouts for queued requests

**The idea.** A proxy must keep the connection open while the gateway waits for an engine.

**Example.** A 60-second proxy timeout can end a request that spends two minutes in the queue.

A waiting request sends no data to the client before dispatch. Allow time for **the queue wait plus
the model's answer**. `QOS_QUEUE_TTL_MAX_MS` defaults to nine minutes. The Background class waits up
to two minutes.

| Component | What to check |
|---|---|
| VM or Docker TLS front end | There is no idle timeout of this kind. |
| Kubernetes with ingress-nginx | The chart sets 15 minutes. See [Ingress settings](#step-2--write-your-values). |
| Your reverse proxy, load balancer or CDN | Raise the idle or read timeout, or lower `QOS_QUEUE_TTL_MAX_MS` enough to leave time for the answer. |

A timeout at an external proxy can look like an upstream failure to the client. Streamscope has no
record of that timeout. A gateway shutting down releases waiting requests immediately and tells
clients to retry. Queued requests do not delay the restart.

### Choose where to apply priority

**The idea.** The gateway orders requests before dispatch. The engine can also order its own queue.

**Example.** If a high-priority request arrives while an engine is busy, it can move ahead
of waiting requests. It must still wait for running work to finish.

Leave engine priority off by default. The gateway then controls the order of waiting requests and can
work with any engine.

Only use **Engine priority only** or enable **the engines run with --scheduling-policy priority** in
**Gateway-managed** mode if you started vLLM with `--scheduling-policy priority`. Otherwise a
non-zero priority can cause a vLLM API error. Priority reorders waiting requests. It cannot interrupt
work already running.

**Admission limits.** When its queue fills, vLLM can return HTTP 503 under `--max-num-queued-reqs` or
`--max-num-queued-tokens`. The gateway tries another eligible replica. If none is available, it holds
the request. Set capacity limits so the gateway normally pauses dispatch before vLLM has to refuse
requests.
