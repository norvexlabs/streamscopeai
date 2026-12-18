# Operator Guide

Everything needed to **deploy, run, and operate the infrastructure** behind Streamscope AI —
install, networking, TLS, backups, recovery, and updates. Once the system is up, configuring the
product itself (tenants, providers, workspaces, users, policy) is the [Admin Guide](ADMIN_GUIDE.md),
done entirely through the web UI, and what its users do — the portal and the `ssai` CLI — is the
[Portal Guide](PORTAL_GUIDE.md).

Streamscope installs in **three form factors**, all running the **same container images** and all
installed by the **same installer, `ssai-stow`** — pick the one that fits how you operate:

- **VM appliance** — a ready-to-boot disk image, self-contained (OS + apps + database in one box),
  with atomic A/B upgrades, a boot health gate and off-host backups. The turnkey path for on-prem,
  air-gapped, and regulated environments. Covered in sections **B–D**.
- **Kubernetes** — a Helm chart wrapping the same images, with a **managed Postgres** outside the
  cluster, horizontal autoscaling, and Ingress + cert-manager for TLS. The elastic path for teams
  already running Kubernetes. Covered in section **F**.
- **Docker** — one command on any machine that runs Docker, database included. The shortest path to
  a running system, and the one to start with if you are evaluating. Covered in section **G**.

Because all three shapes run the same containers, everything you configure later in the Admin Guide
is identical across them — the choice is purely operational. Installing builds nothing from source.

**Contents**
- [A. How Streamscope is delivered](#a-how-streamscope-is-delivered)
- [B. Install the VM appliance](#b-install-the-vm-appliance)
- [C. Per-platform install recipes](#c-per-platform-install-recipes)
- [D. Day-2 operations](#d-day-2-operations)
- [E. Settings & environment reference](#e-settings--environment-reference)
- [F. Kubernetes deployment](#f-kubernetes-deployment)
- [G. Docker deployment](#g-docker-deployment)
- [H. Serving your own models with vLLM](#h-serving-your-own-models-with-vllm)

Section A (how a release reaches you), the settings reference (E), section H (running your own
inference engine behind the gateway) and everything in the Admin Guide apply to all three shapes.

---

## A. How Streamscope is delivered

A release is published to the GitHub Container Registry, `ghcr.io/norvexlabs`, as one signed set:
the container images, the installer, the Helm chart, the VM's OS bundle and its disk images, and an
OpenTofu package (its roots, [below](#the-releases-opentofu-package)), all for the same version (`v<version>`, never rewritten). Every package is public: nothing needs an account
or a sign-in to install.

The commands in this guide read `ghcr.io/norvexlabs`. A site that installs from its own mirror
(below) puts the mirror's prefix in its place, written `<registry>` where a command names it.

### What you need

- **Docker** on the machine you install from — even for Kubernetes and the VM, because the installer
  itself is delivered as an image. Nothing else: no source tree, no language runtimes.
- **Access to `ghcr.io`** from that machine and from the hosts that run the install, or a mirror
  (below) for a site without internet.

### Getting the installer

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh --version        # the installer's release and its Stowage version
sh streamscopeai.sh …                # Docker install; `k8s …` and `vm create …` for the other shapes
```

`--pull always` fetches the current installer. Without it, Docker reuses the installer it kept from
an earlier run, which is an older release.

**An outdated `streamscopeai.sh` refuses to run.** Before a command that chooses a release (an
install, `vm create`, `vm seed`, `k8s install`, an upgrade, `reset-db --new-baseline`, `tune`,
`describe`, `schema`, an audit, an SBOM or mirror export), the script reads the latest release of
its channel. It reads it from the registry, or from your mirror when you install from one. When a
newer release exists, the script stops with exit code 1. It prints the `docker run … >
streamscopeai.sh` line that fetches the current installer. Run that line, then run your command
again.

| What you ran | Why it is refused | What to do |
|---|---|---|
| an old `streamscopeai.sh`, to install or upgrade | a newer release exists | fetch the current installer with the line the refusal prints |
| an old `streamscopeai.sh`, to reach an older release on purpose | the script cannot tell that you mean it | name the release: `upgrade --version <version>`, `k8s upgrade --version <version>` or `audit --version <version>` |
| an old release's installer, to install that release again (a rebuild from its backup) | a newer release exists | run it with `STOWAGE_PINNED=1`: `env STOWAGE_PINNED=1 sh streamscopeai.sh …` |
| another release's `streamscopeai.sh`, for a `k8s` command that changes the release a cluster runs: `k8s provision`, `k8s reset-db` (without `--new-baseline`), `k8s secrets`, `k8s kit`, or `k8s upgrade` given `--values`, `--given`, `--kit` or a registry or sysctl flag | the cluster runs another release, and this command must not move it (exit code 3) | run the `docker run … installer@sha256:…` line the refusal prints, which fetches the installer of the running release, then run the command again |
| the same `k8s upgrade`, when you want the newer release too | the change and the move are two steps | with `--values` or a registry or sysctl flag: add `--version <version>`; with `--given` or `--kit`: run `k8s upgrade --version <version>` first, then the command again with that release's installer |

Some runs never refuse:

- with `--offline` (no registry contact);
- with `--json` or `--sarif`: the refusal becomes a warning on stderr;
- when the registry cannot be reached: one warning says the script could not check;
- with `--version`: you named the release;
- a command that acts on the release you run and does not choose one: `status`, `provision`,
  `rollback`, `reset-db` (without `--new-baseline`), `secrets`, `kit`, `updates`, and the `k8s`
  and `vm` commands not named above. These do not read the channel; on Kubernetes the changing
  ones still need the installer of the running release (the table above);
- the installer an install keeps (`<dir>/ssai-stow`) and the VM's own installer.

`streamscopeai.sh` is a small POSIX script carrying `ssai-stow`, which in turn carries the
release — its manifest, its deployment definition and the keys that sign it — so an install needs
nothing else. The script unpacks `ssai-stow` into a private directory, runs it and removes it.
A Docker install keeps its own copy (`<dir>/ssai-stow`) for day-2 work, the VM carries one in
its OS, and `ssai-stow script` prints the bootstrap script again, to copy an installer to
another host. Where this guide writes `ssai-stow k8s …`, `ssai-stow vm …` or
`ssai-stow mirror …` on your workstation, run it as `sh streamscopeai.sh k8s …` (and so on).

Every release the installer reads — an upgrade, a version you name — must be signed by a key it
trusts; an unsigned or foreign release is refused.

Each image, the installer, the OS bundle and each disk of a release carries an SBOM (SPDX), attested
with the release's signing key. An image's SBOM also lists what is compiled into it — the Rust
crates of each binary, the packages the console bundles — which no scan of the image itself finds.
The admin API's image carries the `ssai` CLI for every platform the gateway serves, so its SBOM, its
signature and the audit below cover the CLI your members download too. On your workstation, `ssai-stow audit [--version V] [--fail-on gate|high]
[--os] [--all | --json | --sarif] [--db FILE]` checks those attestations and scans them for known
vulnerabilities. It starts with its answer: `OK: nothing needs your attention.`, or how many findings
need it — high or critical, with a fixed version upstream, neither accepted by the release's gate nor
judged not affected — in a block per artifact naming whose it is and what fixes it, with a table of
its advisories: severity, advisory, the CVEs it stands for, package, installed version, fix, standing
(needs attention, accepted until a date, or not affected) and the description. The table needs an
installer of release 2026.12.37 or later (`sh streamscopeai.sh --version` shows yours); it is
coloured in a terminal and plain in a file or a pipe. Every other artifact gets one line, and `--all` lists every finding. `--sarif` prints the audit as SARIF 2.1.0, for a
code-scanning view. A Go finding whose
vulnerable code the program does not link is judged not affected, from the release's signed VEX. A
finding the release's own gate accepted is counted as accepted (`--all` shows `accepted until <date>:
<reason>`), and one line says whether that gate was applied and passes today: `--fail-on gate` exits 1
where it does not (an expired acceptance counts
again; a release before 2026.12.31 records no gate and is refused), while `--fail-on <severity>`
counts accepted findings too. The audit covers the images and the installer, what a Docker host, a
cluster and your workstation run; the VM appliance's operating system (its OS bundle and disks) is
audited on its own with `--os`. `--db` gives the scanner's database to a machine that cannot fetch
it.
`ssai-stow sbom export DIR [--version V]` writes the verified SBOMs (SPDX) and VEX (OpenVEX) as files
for your own tools (`grype --vex`, `trivy --vex`). Both read a mirror
with `--registry` (and `--registry-ca`), and a mirror export carries the SBOMs and the scanner.

### Sites without internet

A site without internet runs a registry of its own (a **mirror**), and each release crosses the gap
as one file:

```bash
# On a machine with internet:
ssai-stow mirror export [--channel stable] [--version V] [--output FILE] [--disks qcow2,ova|none] \
                        [--shapes docker,kubernetes,kairos]
# On the site, signed in to the mirror with `docker login`:
ssai-stow mirror import streamscopeai-<tag>.oci.tar --to <mirror>/streamscopeai [--registry-ca ca.pem]
```

The archive holds the release, its images, installer, chart, OS bundle and disk images, byte for
byte, so its signatures still verify from the mirror. It carries the channel's latest release unless
`--version` names another (to hold a site at one, or to cross a schema barrier one release at a
time); `--disks` limits the disk formats, and `--shapes` the shapes the site runs — leaving out
`kairos` leaves out the OS bundle and every disk, most of the archive's size. Then each shape
reads the mirror:

| Shape | Install from the mirror |
|---|---|
| Docker | `ssai-stow --registry <mirror>/streamscopeai --registry-ca ca.pem` |
| Kubernetes | `ssai-stow k8s install --image-registry <mirror>/streamscopeai --registry-ca ca.pem` |
| VM | `ssai-stow vm create --registry <mirror>/streamscopeai --registry-ca ca.pem` |

`--registry-ca` is the PEM of the certificate authority the mirror's certificate chains to
(certificates only). The installer records the mirror at the first install, and later upgrades and
`updates` look for new releases there; a newer release crosses the same way. A mirror that asks for
a sign-in is read with a login of the install's own, `--registry-login-file FILE` (`-` for standard
input): a Docker config file holding one entry for the mirror's host, `{"auths": {"<host>":
{"auth": "<base64 of user:password>"}}}`. Mint one per install, so revoking one install's login
leaves every other pulling. The Docker install records it beside its directory, readable by you
alone, and `ssai-stow registry-login FILE|-` replaces it later (`--remove` removes it); `vm create`
sends it to the VM's first install over SSH, and `sudo ssai-stow registry-login -` on the VM
replaces it; `k8s install` and `k8s upgrade` write the release's pull Secret from it, which a later
upgrade without the flag keeps. `status` names the login's host, never the login, and `secrets
export` does not carry it. Without one, the Docker install reads the mirror with your own `docker
login`. On Kubernetes the cluster's nodes pull the images themselves, so they must already trust
the mirror's CA.

---

## B. Install the VM appliance

### VM sizing

| | vCPU | RAM | Data disk space |
|---|---|---|---|
| **Minimum** | 2 | 4 GB | 20 GB |
| **Recommended** | 4 | 8 GB | 40 GB |

`vm create` sizes a new VM at the recommended size unless you give another, and refuses one under
the minimum.

**RAM** — 4 GB runs the gateway; 8 GB leaves headroom for load. The services use what the VM has:
at every boot the database, the gateway and the admin API are each given a share of its memory
(30 %, 20 % and 10 %, up to 16 GB, 8 GB and 4 GB), and the database sizes its cache from its share.
A VM given more memory uses it from its next boot.

**Users** — with 500 active users (each opening one of their sessions every 20 seconds in the portal,
coding agents sending turns, a few administrators on the console), every service's measured peak
stayed well inside the share a 4 GB VM gives it. Large requests cost memory while they are handled: the
gateway holds about 15 MB for each 256K-token turn in flight (60 MB for a million tokens), and the
admin API about 25 MB for each 256K-token session being opened (100 MB for a million). With many
such at the same moment, choose the recommended size or larger.

**Gateway memory under agents** — the gateway's memory is its share above (at least 512 MB; on
Kubernetes, 1 GB for each of its replicas). Held to 512 MB, the smallest any shape gives it, and
measured with 400 coding agents active at once (each sending model turns on a growing
conversation, calling MCP tools behind one virtual server and searching and fetching the web, with
a few seconds between steps), the gateway used about 300 MB and was still growing by about 4 MB per ten
minutes at the end of a 15-minute hold. Developers' real sessions weigh more: measured with 250
developers each replaying a recorded working day through their own coding agent (a median turn of
about 117,000 input tokens, up to about 80 turns in flight at once), a 512 MB gateway answered
nearly half the attempts with 429 for memory (agents retry; about 8 % of turns still went unanswered
within a minute), while a gateway given 2 GB refused none and used at most about 600 MB. **For
that many active developers, give the gateway at least 1 GB** — the recommended VM size gives it
1.6 GB, a Kubernetes replica 1 GB. What 512 MB does not hold either is a burst of large turns all in
flight together — hundreds of agents each sending its next turn the instant the last one ends: for
that load, raise the gateway's memory or run more gateway replicas. Web fetches are held to their own share of the gateway's memory (96 MiB by default,
`WEB_FETCH_MEMORY_MIB` in Settings → System, at least 16, a gateway picks a change up when it restarts): under a flood of large pages a fetch is answered
"too many requests" rather than the gateway running out of memory. Measured with 64 callers fetching
pages without pause through a 512 MB gateway, it peaked at about 220 MB with 8 MB pages and stayed
inside its limit with 256 KB ones; 400 agents fetching on 40 % of their steps used about 310 MB.

The VM's network is tuned at each boot for its size and for the gateway's many connections (the
`network` profile).

**Disk** — the sizes above are the space for the appliance's data (the database, audit and session
history, the gateway's buffers and the bundled container images). The appliance also keeps **two OS
systems** (active and passive, for atomic A/B rollback) and a recovery system; `vm create` adds the
space they take to the disk it makes and prints both (`a 43 GiB disk (the OS 23 GiB, the app 20
GiB)`). Size up from the minimum with your retention window and request
volume, and add the backups it keeps if you keep them on the VM (*Backups kept on the appliance*
in § D); the appliance tightens retention on its own as the disk fills (see *Disk pressure* in § D).

### Prerequisites (operator workstation)

- **Docker**, to fetch the installer (§ A).
- An **SSH key pair**. Your public key is the only way into the VM: SSH is key-only and there is no
  password, on SSH or on the console. The VM's SSH allows at most 4 authentication tries and no port,
  agent or X11 forwarding: with an SSH agent holding more keys, connect with
  `ssh -i <key> -o IdentitiesOnly=yes`. A session that stops answering is dropped after 10 minutes.
- **DNS names** for the five routes the appliance serves over HTTPS (see *TLS modes*): the console,
  the API, the gateway, and the two metrics endpoints.
- For `--tls dns-cloudflare`: a **Cloudflare API token** with *Zone → DNS → Edit* on each name's zone.
- To have the VM created for you rather than by hand: [OpenTofu](https://opentofu.org) and an
  OpenTofu root of your own (see [section C](#c-per-platform-install-recipes)).

### Step 1 — Run the guided installer

```bash
sh streamscopeai.sh vm create --platform <platform>
```

It walks the whole preparation end-to-end, asking what it was not given as a flag:

1. **The platform** — `truenas`, `proxmox`, `libvirt`, `vmware`, `hyperv`, `azure`, `gcp` or `aws`
   (only the platforms the release publishes a disk for are offered). The platform decides the disk
   format and how the configuration reaches the VM.
2. **The machine** — host name, administrator user name and SSH public key, network (DHCP, or a
   static `--address A/P` with `--gateway` and `--dns`), the sources SSH accepts (`--ssh-allow`;
   without it a VM on AWS, Azure or Google Cloud accepts your workstation's public IPv4 address
   alone — looked up from an internet address service, and the run stops when it cannot be; SSH
   over IPv6 is refused — and a VM on
   the other platforms every source, with a warning) and the time zone (`--timezone`, default UTC).
   On a cloud, name the operators' addresses with `--ssh-allow` when yours changes (a dynamic or VPN
   address): SSH from any other is refused, which is the *Lost SSH* case of the recovery playbook.
   The sources are changed later over SSH (*Changing the SSH sources*).
3. **The product** — the TLS mode, the five domains, and the install questions: the platform
   administrator's email, the organisation to create and its administrator, and the addresses
   allowed to scrape metrics. Every answer is reviewed before anything is written.
4. **Downloads the disk image** for the platform and checks it against the release. Not every
   release publishes disks: one that does not boots the newest disk set of its channel, and the
   VM's first boot then writes the release's own OS and reboots into it once more before it
   installs.
5. **Writes the VM's configuration** — a seed ISO (`<hostname>-seed.iso`) for hypervisors, or a
   user-data file (`<hostname>-user-data.yaml`) for clouds — and **prints the next steps for your
   platform**. It never creates the VM itself (an OpenTofu root of yours can: section C). It never
   replaces a seed it finds: to run it again for the same host name, move away the one an earlier
   run wrote.

**The VM's configuration carries no secret** — but for a one-time SSH host key (written readable by
you alone) whenever `vm create` sends something over SSH (`--secrets`, a secret input, a `byo`
certificate), which the VM stops serving once it is installed: keep the seed as private as the
key. Every secret — the encryption key, the signing secret,
the database passwords — is generated on the VM at its first install and never leaves it unless you
export it (see *Secrets & security model*). A secret input — a Cloudflare token — and a `byo`
certificate never enter the configuration either. Give them to `vm create` — a secret input in the
`--answers` file (`vm create` refuses one in `--set`), the certificate with
`--cert`/`--key`/`--ca` or the answers file's `tls` section — and they are checked before the VM
exists, the first boot waits for them, and they are sent over SSH to the first install, pinned to
the VM's one-time host key. With a VM you create by hand, `vm create` writes them to a private
`<hostname>.given` file beside the seed — it holds them in the clear — and prints the one command
that delivers them: run that one as printed, which pins the VM's one-time host key (kept in a
`.known_hosts` file beside it) and deletes both files once the install took them, rather than a
plain `ssh … install --given -`. Until you run it, `status` says the VM is not installed, and a
plain `install` is refused, naming `--given`; the file lost, `install --new-secrets` goes on
without it, given the certificate and secret inputs again by their flags (`--cert`, `--key`,
`--ca`, `--answers`). A boot after the install began retires the one-time key, and ssh then refuses
it: check the VM's own key on its console, and run the printed command without its host-key
options. `--secrets` takes
no `byo` certificate: it restores an install (the Cloudflare token comes back with the exported
secrets), so create a `byo` VM with `--secrets` in another mode and move it to `byo` by a re-run.
One not given is named at the end, for you to give over SSH:

```bash
ssh -t <user>@<vm> sudo ssai-stow install             # asks for what is still due, then installs
```

**The `vm create` flags** (each is asked on a terminal when not given):

| Flag | Description |
|---|---|
| `--platform P` | The target platform (above). |
| `--out DIR` | Where the disk and the seed are written (default: the current directory). |
| `--hostname H` | The VM's host name (default `streamscopeai`). |
| `--user U` / `--ssh-key FILE` | The administrator and their SSH public key (default your user name and `~/.ssh/id_ecdsa.pub` when it is a P-384 key, then `id_ed25519.pub`, then `id_rsa.pub`; a P-256 `id_ecdsa.pub`, what `ssh-keygen -t ecdsa` makes without `-b 384`, is passed over and named. A VM made with `id_ed25519.pub` by the earlier default, by an operator who now also holds a P-384 `id_ecdsa.pub`, is reached with `--ssh-key ~/.ssh/id_ed25519.pub`). The administrator has passwordless `sudo`. The VM allows 4 authentication tries: keep the private key beside the `.pub`, which `vm create` then connects with alone, or an SSH agent holding at most 4 keys. |
| `--network dhcp\|static` `--address A/P` `--gateway G` `--dns D,…` | The install-time network (IPv4). Change it later without reinstalling — see *Changing the network settings*. |
| `--ipv6` [`--address6 A/P` [`--gateway6 G`]] | Turn IPv6 on: the VM takes its addresses from router advertisements (and DHCPv6 with `--network dhcp`), plus an optional static IPv6 address beside them and its gateway (`--gateway6` needs `--address6`). Without `--ipv6` the VM has no IPv6 at all. |
| `--ssh-allow CIDR,…` | The sources SSH accepts (IPv4 or IPv6). Leave out the address you reach the VM from and you lock yourself out. Without it, a VM on AWS, Azure or Google Cloud accepts SSH from your workstation's public address alone (`0.0.0.0/0,::/0` accepts every source); on the other platforms, from every source. |
| `--timezone ZONE` | IANA zone name, e.g. `Europe/Paris`. |
| `--tls MODE` `--domains route=host,…` | How the appliance serves (see *TLS modes*). |
| `--cert FILE` `--key FILE` `--ca FILE` | The `byo` certificate, its key and its issuing CA, sent over SSH to the first install. Give `--ca` for a private CA: without it the chain is checked against your workstation's trusted CAs. |
| `--http-port N` `--https-port N` | Move the front's ports. |
| `--set KEY=VALUE`, `--answers FILE` | The install answers and the advanced settings of § E. `--answers` is a YAML map, `KEY: value`, and may carry the front's TLS settings in a `tls` section (`mode`, `cert`, `key`, `ca`, paths relative to the file); a flag wins over the file. |
| `--secrets FILE` | A decrypted secrets export: rebuild a VM with the secrets of one that was lost (see *Recovery playbook*; an export taken before 2026.11.89 needs the line `export: true` added, scenario 6). The secrets go only to the VM `vm create` made: until its install, the VM serves a one-time SSH host key its seed carries, and `vm create` prints that key's fingerprint for you to check before you send the secrets. |
| `--registry PREFIX` `--registry-ca FILE` | Install from a mirror (§ A). |
| `--registry-login-file FILE` | The VM's own login to the registry it pulls from (§ A), sent over SSH to the first install. |
| `--tune-profile default\|network` | The VM's network tuning (default `network`, for the gateway's many connections). On an installed VM, `sudo ssai-stow install --tune-profile P` changes it, and `--tune-profile release` returns to the release's own. |
| `--no-input` | Ask nothing: flags and defaults decide. |

### Step 2 — Boot the VM

Follow the steps `vm create` printed (more per platform in [section C](#c-per-platform-install-recipes)):
import the disk, attach the seed ISO as a CD-ROM (or put the user-data file in the cloud's user-data
field) and start the VM.

On first boot the VM runs its recovery system, installs itself, resets and reboots into the active
system, then installs Streamscope from the images the OS carries — nothing is pulled — and runs the
provisioning: the platform administrator, the organisation and its administrator. Allow a few
minutes before verifying.

The VM's **IPv4 address is shown on the console** above the login prompt, with the SSH command to
connect (and, with `--ipv6`, its IPv6 address too), so you can read a DHCP-assigned address without
logging in.

> **Do not attach a QXL display adapter.** QXL hangs the appliance's shutdown, so the VM stops
> responding partway through a reboot and never completes an update. VMware's default adapter is
> fine, and so are `virtio-gpu`, `bochs`/`stdvga` or `cirrus` on QEMU. On TrueNAS give the VM no
> Display device; on Proxmox keep the default `std`; with `virt-install` / virt-manager pass
> `--video virtio`, because their SPICE default is QXL.

### Verification

| # | Check | Pass criteria |
|---|---|---|
| 1 | `ssh <user>@<vm> ssai-stow status` | The OS and the installed release on the same version, its channel, every service `running`, no `not finished` line |
| 2 | `ssh <user>@<vm> ssai-stow health` | `ready` — until the boot is over and the health gate has judged it, it says so instead (`the boot is still bringing the install up`, then `the health gate has not judged this boot yet`): run it again |
| 3 | `ssh <user>@<vm> ssai-stow ps` | Every service up and healthy |
| 4 | `curl -I https://<console-host>/` | a redirect to the portal, valid certificate (or the local CA with `internal`) |
| 5 | Browser → `https://<console-host>/admin` → sign in | Lands on the dashboard |

The accounts provisioning created and their passwords are in `/usr/local/streamscopeai/credentials.txt`
on the VM (readable by root only): `ssh <user>@<vm> sudo cat /usr/local/streamscopeai/credentials.txt`.
Copy them to your own secret store, then delete the file.

The VM is up. The organisation administrator signs in at `https://<console-host>/admin`, the
platform administrator at `https://<console-host>/system`, and users reach their portal at the
host's root. The platform reaches nothing on your private network until the platform administrator
lists it under **Settings → Egress** (a model server on the LAN, internal MCP servers, the extensions —
§ E, *Internal-egress posture*). Identity providers, more providers and users are configured
through the UI — continue in the [Admin Guide](ADMIN_GUIDE.md).

### Advanced & reference

#### Secrets & security model

- **Secrets are generated on the VM.** The first install generates the encryption key, the signing
  secret, the internal service secret, the gateway token and the database passwords, and keeps them
  on the VM's persistent partition, readable by root only. Neither the disk image nor the VM's
  configuration carries any of them.

- **Each service gets only the secrets it uses.** Only the admin API holds the full set. The
  **gateway** gets the data-encryption key and its gateway token, the **console** the internal
  service credential it needs to complete a sign-in, and the **TLS front end** the Cloudflare token,
  which it reads only with `dns-cloudflare`. Nothing here is configurable and it needs no operator
  action; it means a compromise of the gateway, the console or the TLS front end does not expose the
  database passwords or the signing secret.

- **App data at rest.** `ENCRYPTION_KEY` encrypts upstream provider credentials in Postgres
  (AES-256-GCM). It is permanent: a database restored without it cannot decrypt them.

- **Export the secrets for disaster recovery.** The VM holds the only copy until you export one:

  ```bash
  ssh <user>@<vm> ssai-stow secrets export --recipient age1… -o - > streamscope-secrets.age
  ```

  The file is encrypted to the age public keys you name (1 to 16, repeat `--recipient`); no private
  key is needed on the VM. Prefer **post-quantum** keys (`age-keygen -pq`, `age1pq1…`; age 1.3 or
  later): whoever keeps a copy of a file encrypted to a classic `age1…` key can open it once quantum
  computers break X25519. A list of classic keys alone is warned about, never refused, by `secrets
  export`, by `backup config` and `backup status`, and in the log of every backup encrypted to it. A
  list must not mix the two kinds, which is refused when given: to move,
  replace every recipient at once, and keep the old private key to decrypt the exports written
  before. Keep the export **off the VM**, beside the age private key that decrypts it — it is what
  lets a rebuilt VM read the data a backup restores (see *Recovery playbook*). From 2026.12.15 on it
  also carries what the install was given beyond its secrets — its other inputs, a `byo` front's
  certificate, key and CA and its client CA, the TLS mode — which an install from it takes back
  (`install --secrets`; `vm seed --await-secrets --tls byo` waits for such an export with its
  certificate): export again once you run 2026.12.15 or later.

- **Backups are one-way.** Backups are encrypted to age **public** keys; the VM never holds a
  private key, so a compromised VM cannot decrypt its own past backups (see *Backup & restore*).

#### Rotating `AUTH_SECRET`

`AUTH_SECRET` signs every browser session, portal session, CLI token, and MCP OAuth token.
**Only the admin API holds it** — the gateway is given public verification keys instead, so
there is nothing to rotate there.

Each token records which secret signed it, and Streamscope can hold two at once: the one it
signs with, plus a second it will only ever *verify* against. The installer rotates it in three
passes, each of which restarts the services that read it:

```bash
ssai-stow secrets rotate AUTH_SECRET --stage           # 1. a new secret, accepted but signing nothing yet
ssai-stow secrets rotate AUTH_SECRET                   # 2. swap: new tokens sign with the new secret; old ones still verify
ssai-stow secrets rotate AUTH_SECRET --finish          # 3. retire the old secret
```

On the VM run them over SSH; on Docker add `--dir <dir>`; on Kubernetes use
`ssai-stow k8s secrets rotate AUTH_SECRET …`, which restarts the pods one at a time. Nobody is
signed out by the first two passes: between any two, every service accepts tokens signed by either
secret, so a replica that has restarted and one that has not are interchangeable.

Run `--finish` once every token issued under the old secret has expired — the longest-lived is the
30-day OAuth refresh token, so wait 30 days to be certain, or accept a shorter window and sign the
stragglers out.

**Retiring a secret takes effect through config sync, not through a restart.** The gateway
learns which keys to accept from the configuration the admin API pushes it, so retiring the old
secret stops MCP OAuth tokens signed by it only once every gateway has picked up the new
configuration — normally a second or two. Watch the sync indicator in the console if you need to be
sure. Browser, portal and CLI sessions are checked by the admin API itself and stop the moment it
restarts.

#### Replacing `INTERNAL_SERVICE_SECRET`

`INTERNAL_SERVICE_SECRET` is shared by the admin API, the console and the install's disk-pressure
watch (which reads it on each call), and nothing stored is derived from it, so it is replaced in one pass rather than rotated in three:

```bash
ssai-stow secrets rotate INTERNAL_SERVICE_SECRET        # a new value; the admin API and the console restart with it
```

It asks first, as the old value is not kept (`--yes` confirms without asking). On Docker add
`--dir <dir>`. Sign-ins that complete while the two services restart fail and are simply tried
again, as is a disk-pressure request; sessions already open are unaffected. On Kubernetes the installer does not replace it.

#### TLS modes

The appliance and the Docker deployment serve through a built-in TLS front end. `--tls` picks where
its certificates come from; renewals are automatic. Each route has its own hostname:

| Route | Serves | Domain input |
|---|---|---|
| `console` | the admin console and the user portal | `ADMIN_DOMAIN` |
| `api` | the admin API (machine-facing: CLI, automation, OAuth) | `API_DOMAIN` |
| `gateway` | the LLM / MCP / A2A gateway | `PROXY_DOMAIN` |
| `metrics-api` | the admin API's Prometheus metrics | `METRICS_API_DOMAIN` |
| `metrics-gateway` | the gateway's Prometheus metrics | `METRICS_GATEWAY_DOMAIN` |

Give them with `--domains console=admin.example.com,api=api.example.com,gateway=gateway.example.com,metrics-api=metrics-api.example.com,metrics-gateway=metrics-gw.example.com`
(or the domain inputs with `--set`). Use separate names: the console and the API must be different
origins — command-line tools and integrations discover the API address from the console.

| Mode | Certificate source | Required input |
|---|---|---|
| `acme` | Let's Encrypt, HTTP-01 / TLS-ALPN | ports 80 and 443 reachable from the internet; optional `--set STOWAGE_ACME_EMAIL=ops@example.com` for expiry notices |
| `dns-cloudflare` | Let's Encrypt, DNS-01 through Cloudflare | `STOWAGE_CLOUDFLARE_API_TOKEN` (secret; *Zone → DNS → Edit* on each zone). Works even when 80/443 are not public |
| `byo` | your certificate | `--cert FILE --key FILE` (PEM, covering every domain, unexpired); optional `--ca FILE`, the issuing CA — see CLI trust below. On the VM, `vm create` takes them too and sends them over SSH to the first install (below) |
| `internal` | the front end's own local CA | none — smoke tests and evaluation; browsers warn |
| `none` | plain HTTP on a loopback address | Docker only (§ G) |

**Another ACME CA.** In the `acme` and `dns-cloudflare` modes the certificates come from Let's
Encrypt unless `--acme-ca URL` names another ACME directory (an `https://` URL: a private CA such as
step-ca, or another public one); `--acme-ca-root FILE` gives the PEM root that directory's own TLS
chains to, when the host would not trust it otherwise. Docker installs and the VM's install re-run
take both, and a re-run keeps them; `--acme-ca none` goes back to Let's Encrypt, and a move to
`byo` or `internal` drops them.

**No P-256 CA in the chain.** Windows stops trusting roots with a P-256 key on 2027-02-23, and
Chrome, Edge and WebView2 refuse a chain holding a P-256 CA from 2027-03-15 — the `ssai` CLI on
Windows follows the same decision. The installer and `ssai-stow status` (`ca_warnings` in `status
--json`) warn of such a CA in the chain the front serves, and in the CAs you give it; the front
serves on either way. The fix: a certificate from a P-384 CA for `byo`, an
ACME directory whose chain is P-384 for `--acme-ca` (Let's Encrypt's ECDSA chain is), or, for an
`internal` root made by a release before 2026.12.10, a new install not made from its export.

Every HTTPS route sends `Strict-Transport-Security`, except with `internal`, where a pin would make
the self-signed warning impossible to click through. With `byo` and a **private** CA, make sure every
browser trusts that CA before the first visit.

**Changing the mode or the certificate later** is a re-run of the install (on the VM over SSH, as
`sudo ssai-stow install …`; on Docker as § G describes):

```bash
sudo ssai-stow install --tls byo --cert cert.pem --key key.pem [--ca ca.pem]          # move to your own certificate
sudo ssai-stow install --cert new-cert.pem --key new-key.pem                          # renew a byo certificate
sudo ssai-stow install --given - < token.yaml                                           # rotate the Cloudflare token
sudo ssai-stow install --tls dns-cloudflare --given - < token.yaml                     # move to DNS-01
```

`token.yaml` keeps the token off the command line and out of the shell history: `project:
streamscopeai` and `inputs:` holding `STOWAGE_CLOUDFLARE_API_TOKEN: <token>`; delete it once given.

`--tls` moves between `acme`, `dns-cloudflare`, `byo` and `internal`. A VM can start in `byo`:
`vm create --tls byo --cert FILE --key FILE [--ca FILE]` checks the certificate before the VM exists,
and sends it over SSH to the first install, pinned to the VM's one-time host key — never in its
configuration. A `byo` VM rebuilt with `--secrets` (*Recovery playbook*) is created in another
mode and moved to `byo` by a re-run.

> **CLI trust for private CAs.** When TLS is publicly trusted (`acme`/`dns-cloudflare`), the
> `ssai` CLI installer needs no extra setup. When the gateway uses a **private** CA — the
> local CA of `internal`, or a `byo` certificate signed by a private root — the CLI installer fetches
> that root from the API, shows its subject/serial/SHA-256 fingerprint for you to validate, and
> installs it into the OS trust store (trust-on-first-use). For `internal` this is automatic. For
> `byo`, give the issuing root with `--ca FILE` so it can be published; without it, a runner that
> doesn't already trust your enterprise root can't install the CLI over TLS (the installer refuses
> rather than trusting a leaf certificate).

> **The `internal` local CA's name, and a trust collision.** A new install's local CA is an ECDSA
> P-384 root named for itself alone, `streamscopeai Local CA <year> <ID>` (the ID taken from its
> key), so no other root shares its name. An install made before keeps the root its members already
> trust, across upgrades and a rebuild with `--secrets`, and with it that root's generic name
> (`Caddy Local Authority - … Root`), which every Caddy local CA uses — only the key differs. A
> browser or a Windows machine that already trusts a *different* root of that name (from local
> development, `caddy trust`, another install) matches the certificate to it by name, verifies with
> the wrong key, and refuses: `SEC_ERROR_BAD_SIGNATURE` in Firefox, a signature error on Windows —
> no click-through. Fix: remove every other **"Caddy Local Authority"** entry from that machine's
> trusted authorities (Firefox: Settings → Privacy & Security → Certificates → View Certificates →
> Authorities; Windows: `certlm.msc` → Trusted Root Certification Authorities), then import this
> install's root, which `https://<api-host>/api/v1/cli/ca` serves. Moving an existing install to a
> uniquely named root is a new root every member must trust again, so no upgrade does it; a fresh
> install (without `--secrets`) gets one. The local CA names no revocation service, so Windows
> `curl.exe` refuses an `internal` install even with its root trusted
> (`CRYPT_E_NO_REVOCATION_CHECK`) unless given `--ssl-no-revoke`; browsers and the `ssai` CLI carry
> on. For real browser access use `byo` or `acme`/`dns-cloudflare` instead.

#### First-boot lifecycle

1. The VM reads its configuration from the seed ISO (or the cloud's user-data) at first boot: host
   name, administrator and SSH key, network, SSH allowlist, time zone and the install answers.
2. Its recovery system installs the OS, resets and reboots into the active system; the persistent
   data partition grows to fill the attached disk.
3. The boot loads the bundled images and makes the first install from the answers — or, when
   `vm create` sends something over SSH, the install that delivery runs: generates the
   secrets, starts the stack and runs provisioning. `ssai-stow status` says `not finished` until
   that is done, and names the command that runs it again if it failed.
4. A health gate judges every boot: the install must be up, on the release the OS carries, and ready.

Persistent state (the database, the gateway's buffers, the front end's certificates, the install's
settings) lives on the persistent partition and survives reboots **and** A/B OS upgrades. The VM's
firewall drops everything except SSH (from `--ssh-allow`) and the front's HTTP/HTTPS ports.

#### MAC pinning

Most hypervisors mint a random MAC per VM. Give the NIC a fixed MAC on the platform and reserve the
matching DHCP lease so a re-created VM keeps the same IP (handy when DNS records point at the VM).

---

## C. Per-platform install recipes

The disk image is generic — one image per format serves every install; what differs per platform is
the format and how the VM's configuration reaches it. `vm create` picks both from `--platform` and
prints the remaining steps:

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

`vm create` writes the disk and the seed as files and prints the steps by hand; it creates no VM. To
have the VM created for you, keep an **OpenTofu root of your own**: `ssai-stow vm seed --json --platform
<platform>` (with the same machine, TLS and answer flags as `vm create`) prints what a new VM of the
release needs at its first boot — its disk, its seed, its NICs, its size (`size`, the release's
minimum and recommendation) and, for a cloud's firewall in front of it, the ports and sources to let
through (`firewall`) — and the `norvexlabs/stowage` OpenTofu provider reads it (`stowage_vm_seed`),
gives the VM over SSH what its first install waits for, and waits for that install. A complete root
for each platform — TrueNAS, Proxmox VE, libvirt, VMware, AWS, Azure, Google Cloud, Scaleway — is
among that provider's examples (`examples/guides/<platform>-vm` in
`norvexlabs/terraform-provider-stowage`): copy it into your root, give it your platform's
credentials and `tofu apply`. `tofu destroy` removes what it made; its state is your root's alone.

On TrueNAS the example runs two steps through the installer where the platform's own provider
has none yet: `ssai-stow vm truenas import-image` (writes the disk image into a zvol) and `vm
truenas seed` (uploads the seed ISO); the Stowage provider stops the VM before its devices are
deleted. All three read the host from `TRUENAS_URL` (or `TRUENAS_ENDPOINT`, the provider's WebSocket
URL) and the key from `TRUENAS_API_KEY` — from the environment only, never a file — with
`TRUENAS_CA_CERT` (a CA file) or `TRUENAS_INSECURE_SKIP_VERIFY=1` for a self-signed host, and are
safe to run again.

**The VM's SSH host key.** The commands that reach the VM over SSH from your workstation (`vm
host-key`) take its key as one known_hosts line, `--known-hosts-line LINE`: the seed's one-time
key until the first install retires it, then the VM's own. Both are ECDSA P-384 (CNSA 1.0): `vm seed
--json` and `vm host-key --json` list them as `host_keys` (each with `type`, `public_key`,
`known_hosts_line` and `fingerprint`, the P-384 key first), and `vm host-key` prints the P-384 line.
The VM serves no P-256 host key: a VM pinned to one (a `known_hosts` line written from a scan) is
moved before its upgrade to 2026.12.24 or later — take its P-384 line from `vm host-key --json` of
the release it runs (`known_hosts_line_p384`) or from its console (`cat
/etc/ssh/ssh_host_ecdsa384_key.pub`, the address put before the key), `ssh-keygen -R <address>`,
add that line, then upgrade (a VM on a release before 2026.12.10 upgrades first to one from
2026.12.10 to 2026.12.23, which serves the P-384 key). A pin on its ed25519 key keeps working through the upgrade; move it to
the P-384 line afterwards. Your own SSH key may be ECDSA P-384 or RSA-3072 as well (`--ssh-key`).

**A VM created by an installer of release 2026.11.65 or earlier with `vm create --create
opentofu`** keeps running and upgrading as any other VM; only its creation state is left behind, in
`~/.local/state/streamscopeai/vms/<hostname>` on the workstation that created it, which this
installer no longer reads. To remove such a VM, run that earlier installer's `vm destroy
<hostname>`; to manage it with OpenTofu from now on, adopt it into a root of your own with `import`
blocks (each example lists its resources' import IDs). Its host key for `--known-hosts-line` is
that directory's `known_hosts`.

### The release's OpenTofu package

Each release also publishes its OpenTofu roots, signed with the release key, as
`ghcr.io/norvexlabs/streamscopeai-opentofu:v<version>`. Use it instead of an example when one
VM per deployment fits:

| Path | What it is |
|---|---|
| `truenas/` | a complete root for TrueNAS SCALE: the VM, its seed and its install (its `slug` letters and digits only, as TrueNAS names the VM after it) |
| `scaleway/`, `esx/` | the same for Scaleway and VMware vSphere; checked offline only, not yet applied on either |
| `modules/streamscopeai/` | the install's settings alone (TLS mode, names, inputs), for a root of your own |
| `stowage-deploy.yaml` | the descriptor a stack tool reads to run the TrueNAS and Scaleway roots |

The release key: save the block as its own file (the root's `release_public_key_files` and
`cosign --key` read it as a file). `release-2027-p384.pub`:

```text
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEvK8AXBh2xqXJlnvHNmUeSgVfCAfKAOo9
5Kno/lfejm/ypbtybSdEG17LyNNFhzIuLDmURCSRX+faao8KtrnwOnUrIgJT3L7S
9XpmMEenNMwVFJNZpWINcCMaLRzBE8zm
-----END PUBLIC KEY-----
```

On the machine you apply from: OpenTofu 1.11 or later, `xorriso` on TrueNAS and vSphere (the VM's
seed is built there), and `cosign` and `oras` for this check. Check the package's signature, then
unpack it (`cosign` and `oras` are the Sigstore and ORAS tools; the zip is the package's one layer).
The key is on P-384, so `cosign verify` is told to check SHA-384:

```bash
cosign verify --key release-2027-p384.pub --signature-digest-algorithm sha384 --insecure-ignore-tlog=true \
  ghcr.io/norvexlabs/streamscopeai-opentofu:v<version>     # prints the digest it verified
oras pull -o package ghcr.io/norvexlabs/streamscopeai-opentofu@sha256:<that digest>
unzip package/*.zip -d streamscopeai-opentofu
```

Every root needs the same few values:

| Variable | Meaning |
|---|---|
| `setup_admin_email` | the platform administrator (required) |
| `tls` | `acme`, `dns-cloudflare` or `internal` (required) |
| `dns_zone` | names each route `<route>.<slug>.<dns_zone>` (`console`, `api`, `gateway`, `metrics-api`, `metrics-gateway`); or give `domains`, route → name |
| `cloudflare_api_token` | with `dns-cloudflare` only (ignored otherwise), on every plan: a plan without it is refused; give it as `TF_VAR_cloudflare_api_token`, never in a file |
| `installers` | `{ streamscopeai = "ghcr.io/norvexlabs/streamscopeai-installer@sha256:…" }`, the release by digest, 2026.12.24 or later (`oras resolve ghcr.io/norvexlabs/streamscopeai-installer:v<version>` prints it; the provider checks its signature against the key) |
| `release_public_key_files` | the release key above, as a file: the package carries none, so you decide what it trusts |
| `ssh_sources` | the CIDRs the VM's SSH answers (required) |
| `ssh_key_file` | your SSH private key, its `.pub` beside it (default `~/.ssh/id_ed25519`; ECDSA P-384 or RSA-3072 too) |
| `slug`, `location` (the pool, the zone or the datastore) and the platform's own | where the VM goes (required). TrueNAS: `parent_dataset`, `attach` (the bridge), `address`, `gateway`, `dns`. Scaleway: `instance_type`, and `image_id` or `bucket`, as no Scaleway image is published. vSphere: `datacenter`, `esxi_host`, `network`, `address`, `gateway`, `dns` |

`tenant_name`, `tenant_slug`, `tenant_admin_email`, `acme_email`, `metrics_allow` and `inputs` (any
other setting) are optional: a value you leave out is not sent, and the release's default applies.
The release generates its own secrets. Backups are set by `backup`: `recipients` (the age public
keys the backups are encrypted to, required) and optionally `destination`, `keep_local`,
`retention_days`, `schedule` and `profile`, as `ssai-stow backup` takes them. A remote
`destination` takes its rclone configuration as `backup_rclone_config` (give it as
`TF_VAR_backup_rclone_config`); raise `backup_rclone_config_version` to give a changed one again.
`secret_rotations` (secret → a number) rotates a release-generated secret when its number is
raised; `user` is the VM's SSH user (default `ops`).

The platform's account comes from the environment only, never a file: `TRUENAS_ENDPOINT` and
`TRUENAS_API_KEY` (and, for a self-signed host, both `insecure = true` and
`TRUENAS_INSECURE_SKIP_VERIFY=1` or `TRUENAS_CA_CERT`, which the VM's stop before a destroy
reads); `SCW_ACCESS_KEY` and
`SCW_SECRET_KEY`; `VSPHERE_SERVER`, `VSPHERE_USER`, `VSPHERE_PASSWORD` (and
`VSPHERE_ALLOW_UNVERIFIED_SSL` for a self-signed certificate), exported wherever you run OpenTofu:
every plan reads the VM's power from vCenter.

Each root declares an empty `backend "s3" {}`: give its settings with `tofu init
-backend-config=…`, or put another backend in an override file beside it (`backend_override.tf`).
**Encrypt the state before the first apply** (OpenTofu's state encryption, through
`TF_ENCRYPTION`, enforced for the state and the plan): it holds the VM's one-time SSH host key
and every input.

The roots use the Stowage provider (`norvexlabs/stowage` 0.21.0), which no public OpenTofu
registry serves yet: from its GitHub release (`norvexlabs/terraform-provider-stowage`, v0.21.0)
take your platform's zip, `terraform-provider-stowage_0.21.0_SHA256SUMS` and its `.sig`; check the
signature with Norvex Labs' GPG key (`keys/norvexlabs-gpg-public.asc` in that repository,
fingerprint `686D 3351 040F 9F44 63D9 D3AC 0C70 5E9B AA4F 4981`) and the zip with `sha256sum --ignore-missing -c` (on macOS `shasum -a 256 --ignore-missing -c`), then unzip it into
`~/.terraform.d/plugins/registry.opentofu.org/norvexlabs/stowage/0.21.0/<os>_<arch>/`. Each root's
`.terraform.lock.hcl` holds that release's checksums for Linux and macOS, amd64 and arm64.

**Moving a TrueNAS box to this package.** After you update the root, apply its first plan by
itself, with no restore and no removal in it: it replaces the step that stops the VM before a destroy
without running it, and the VM stays up. Until that apply records the new stop, nothing stops the VM
before its devices are deleted, and TrueNAS refuses to delete a running VM's devices. A root from the
package of 2026.12.21 or earlier must not make or restore a VM from the installer of 2026.12.23 or
later (its `installers` digest): that VM's next destroy or restore fails, with the VM left running.
Move the root to this package first; if it already did, move it now (that first apply on its own)
and then destroy or restore.

`installers` names the VM's first release only: a new digest there changes nothing until a restore makes
the VM again. This package makes or restores a VM only from 2026.12.24 or later, and a backup
restores only onto the release it was taken on: upgrade the box to 2026.12.24 or later and take a
backup there before you rely on a restore (a box lost while on an earlier release is restored with
that release's package and the keys its Operator Guide names). Move the root to this package
before the box upgrades to 2026.12.24: an earlier package's provider refuses the box's status after
that upgrade. From 2026.12.24 on, a release before it (signed with the retired P-256 key) can no longer
be named — not as `release_version`, nor by `ssai-stow upgrade --version` or `audit --version`; the
VM's own `rollback` still goes back. The root pins the VM by its P-384 SSH host key; a root moved from an earlier package,
which pinned the ed25519 key, moves to the P-384 one at its next apply with a change, with nothing
to do. To upgrade, set `release_version = "<version>"` and apply: the VM's installer
upgrades it in place. The token reaches the install when
`secret_inputs_version` changes: set it (`1`) at create, and raise it after you rotate the token. `deletion_protection` (default `true`) refuses a destroy:
set it to `false` and apply before `tofu destroy`.

A plan does not reach the VM (`plan_dry_run = false`): an upgrade the installer refuses (a
release it cannot take) fails at apply. Set `plan_dry_run = true` to have the
plan run the installer's dry run over SSH instead.

To use the install's settings from a root of your own, source the module by the package's digest:
`source = "oci://ghcr.io/norvexlabs/streamscopeai-opentofu//modules/streamscopeai?digest=sha256:…"`.
It makes nothing itself: give its `tls`, `domains`, `inputs` and (ephemeral) `secret_inputs` outputs
to your VM's install.

On vSphere (checked offline only, not yet applied on a live vCenter), `power = "off"` shuts the VM's
guest down and keeps its disk, and a refreshing apply brings the VM back to `power` whichever way it
was changed in vCenter; a change of the VM while it is off boots it, and the same apply shuts it
down again, so change it while it runs. The Stowage provider changes the power through vCenter's
API (vCenter 7.0 Update 2 or later), whatever release the box runs; the first apply after moving
a box to this package brings the VM back to `power` if it was changed in vCenter. The root keeps the module's
defaults for the shutdown's timeout. The VM module's README in the package (`modules/vm/README.md`,
vSphere) has the details, the account's privileges and the ESXi host's port included.

### Other hypervisors and clouds

Import the disk `vm create` downloaded (`streamscope-<version>.<format>`) as the VM's boot disk,
attach the seed ISO as a CD-ROM on first boot (or pass the user-data file on a cloud), and start it.
The printed steps name the files. On VMware, import the OVA (it carries UEFI firmware and the VM's
hardware), then add the CD-ROM. With `virt-install` pass `--video virtio` (its default is QXL).

---

## D. Day-2 operations

Every operation on a running VM goes through **`ssai-stow`** over SSH as the administrator
`vm create` made — or through the console's **Appliance** page. The verbs that change the install
itself (`install`) need `sudo`; the rest do not.

### Updates & rollback

> **From the console (super-admin).** The **Platform → Appliance** page operates the appliance
> from the web: view the running version, services, and storage; **restart**, **shut down**,
> **upgrade** (with release notes and live progress), **roll back**, and check for new versions.
> A notification is raised automatically when a newer version is available. The same page changes the
> appliance's **network settings** and its **backups**. The page is shown only on the VM appliance.
> The SSH path below is equivalent and remains the path to use when the console is unavailable.

Updates are atomic A/B swaps of the whole OS + apps:

```bash
ssh <user>@<vm> ssai-stow updates                       # is a newer release out? with its changelog
ssh -t <user>@<vm> ssai-stow upgrade                    # show it, confirm, back up, write, reboot
ssh -t <user>@<vm> ssai-stow rollback                   # back to the release the last upgrade replaced
```

`upgrade` takes the latest release (`--version V` for another). **Read the changelog of every release
between yours and the target**: an entry marked **BREAKING** names what you must do around the
upgrade (a removed install input, a list to fill in, an address that moved). It shows the release and its changelog and
asks to confirm (`--yes` skips the question and is required without a terminal). It then takes a
backup when backups are configured (`--skip-backup`: none, over SSH only — an upgrade from the console always takes it), writes the new system to the passive
slot — **none of that interrupts service** — and reboots after 30 seconds (`--no-reboot`: the next
reboot activates it). That reboot is the upgrade's only downtime. On the way up, the boot dumps the
database before the new release migrates it. The command ends at the reboot it schedules: after it,
`ssai-stow status` and `ssai-stow events` tell how it went.
`upgrade --dry-run` and `rollback --dry-run` run every check the verb runs first and print the
plan, changing nothing; a check that says no exits 3 (refused, nothing changed), as does any verb
told "not now" — a job running, a reboot scheduled, a boot not yet judged — with what to wait for.

**The health gate.** After an upgrade, the first boot of the new system is on trial: unless the
install is up, on the new release and ready within 10 minutes, the gate reboots and the VM falls back
to the passive system, which goes back to the previous release. `status` then shows the failed boot
and why, diagnostics are kept on the VM, and `updates` no longer offers the release that failed.

**Rolling back after an upgrade that changed the database.** The previous release reads past
database changes it does not know, so `rollback` works after such an upgrade too. It checks first,
and refuses — naming the reason and the database dump taken before the upgrade — when the database
carries a change older releases cannot run on (such a release says so in its changelog). Going back
past one means restoring the backup taken before the upgrade (see *Backup & restore*). The health gate
asks the same question before it falls back on its own: when going back is refused, it keeps the new
system running, and `status` says `kept on this system, as going back is refused: …`.

> **Rolling back across a release that changes session tokens signs everyone out.** The
> previous version cannot read tokens the newer one issued, so users sign in again after the
> rollback. Releases with this effect say so in the changelog; the rollback is otherwise unaffected.
>
> **Upgrading can strand the audit a gateway has not yet delivered.** A release that changes how a
> gateway buffers audit records says so in its changelog. Records the gateway still held undelivered
> when it moves onto such a release — including any buffered while the upgrade is under way — are
> not delivered by it: they stay on the gateway's disk and reach the console only if the gateway is
> rolled back (or the health gate falls back), and the gateway reappears in the console as a new
> instance. Before such an upgrade, check that the platform **Overview** shows no audit records
> buffered on gateways, with the console up. The same holds for a Docker install; a Kubernetes
> gateway pod's buffer is its temporary storage, which every rollout replaces (see § F).

`upgrade`, `rollback`, backups, restores and secret rotations run on the appliance as jobs, one at a
time: they keep going if the SSH session drops, and `ssai-stow events [--follow]` shows the
appliance's journal of jobs, reboots and the health gate's verdicts.

### Automating the admin API (operator key)

Scripted provisioning (creating tenants, seeding providers, wiring OIDC) should
not run as a person. Instead, use a long-lived **operator key** — an admin
automation key (`ak-…`) owned by a *service account* in the system tenant, with
**operator** scope — and let your automation hold that. This is product behaviour:
it works identically on every deployment shape.

Provisioning already minted one: it is `OPERATOR_AK` in `credentials.txt` on the VM and Docker,
and in the Secret `<release>-stowage-provision` on Kubernetes. Otherwise, bootstrap it once, then
drop the human credential:

1. Sign in to the admin API with the platform administrator to obtain a session token.
2. With that token, create a service account in the system tenant (the admin
   console's **Auth → Service Accounts** tab) and mint an `ak-…` key on it with
   **operator** scope (the **Keys** page, or the admin API directly).
3. Store the `ak-…` key in your own secret store. Discard the human session token.

From then on, every automated call uses `Authorization: Bearer ak-…` — the key
identifies its own tenant, so no tenant header is needed and no person's password
is in the pipeline. The key is
revocable and every action it takes is attributed to it in the admin audit log,
so a leaked operator key is contained by revoking it (and minting a fresh one),
never by rotating a shared human password. Scope a *non*-operator key to a single
tenant (read-only or admin) when the automation only manages one tenant.

### Backup & restore

Postgres is the only state that cannot rebuild itself — certificates, the gateway's buffers,
container images and seeded configuration all do. A backup is a `pg_dump` encrypted with age as it
streams and uploaded with rclone to a destination off the VM; nothing is written to the VM's disk —
unless you choose to keep the backups on the VM and pull them over SSH instead (*Backups kept on
the appliance*, below). In the `acme` and `dns-cloudflare` TLS modes each backup also holds the
front's ACME account and the certificates it was issued, so a VM rebuilt from it (scenario 6) does
not ask Let's Encrypt for them again, which allows 5 duplicate certificates a week; from a backup
taken before 2026.11.93 the rebuilt front asks for them.

**The appliance is a single node: its database has no standby and no failover.** Its answer to a
lost database or a lost VM is this backup and the *Recovery playbook* below (scenario 6), so what
you can lose is bounded by the backup schedule (your RPO), and how long a restore takes is what the
restore drill measures (your RTO). While the database is down the gateway keeps serving the traffic
it already knows and holds its audit records on the VM's disk until the database is back. A
deployment that must survive the loss of a node runs on Kubernetes with a managed database or
CloudNativePG (§ F, *Backups, HA, and scaling*).

**Profiles**: `full` (every table, every row — the one a restore loads) or `config` (every table's
structure and the settings — tenants, users, keys, providers, routes, policy — without the audit,
session and conversation rows; small enough to take often).

**Set it up over SSH; adjust it from the console.** The rclone config (the destination's remotes
and their credentials) is yours alone, given over SSH: the appliance runs rclone as root, and
rclone's options can name programs it runs, so the console can neither save one nor test with one.
Once you have saved it, the **Appliance → Backup** tab (super-admin) can move the **destination**
to another remote it defines and change the **encryption keys**, **schedule**, **profile** and
**retention**; **Test** tries the saved settings, or those in the form, over your rclone config,
against the destination without saving them; **Run now** takes a backup. To keep every setting yours alone,
`ssh <user>@<vm> ssai-stow backup config --lock`: the console then still shows them, tests the
saved ones and runs a backup, but cannot change them (`--unlock` gives them back). Each change the
console makes is recorded in `ssai-stow events`. The appliance runs only an rclone config
you saved over SSH (`backup config --rclone-config`).

**The rclone config** is an `rclone.conf` made on your workstation with `rclone config` (any rclone
backend: S3, MinIO, Backblaze B2, Wasabi, SFTP, pCloud…; [rclone's documentation](https://rclone.org/docs/)).
Each `[section]` is a remote; `--destination` is `<remote>:<bucket>/<path>`, the part before the
colon one of its sections' names. For example, for an S3-compatible bucket:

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

The defaults are a daily backup at 03:00 UTC (within a 15-minute window; one missed while the VM was
off runs when it is back), kept 30 days (`0` keeps every one). `--recipient` takes 1 to 16 age public
keys; any one's private key decrypts. `backup verify --destination … --rclone-config … --recipient …`
tries settings without saving them. Each backup is named
`streamscopeai-<profile>-<UTC time>-<version>-r<revision>.pgdump.age`.

> **Protect the backup bucket.** The destination credentials live on the appliance, so use a
> **versioned / immutable** bucket (S3 Object Lock, B2 lifecycle) and a **least-privilege**
> (write, no-delete) key, and keep a copy of the destination credentials off-host alongside the
> age key and the secrets export for a total-loss rebuild.

**Restore** replaces the database with a `full` backup:

```bash
ssh <user>@<vm> ssai-stow restore <object> --identity - --yes < backup.key
```

With the key on standard input there is no terminal to confirm on, so `--yes` confirms it. It
stops every service but the database, loads the backup into a database of its
own beside the current one, and swaps the two only once the load succeeded — a restore that fails
leaves the database as it was. Then the stack comes back and provisioning runs on the restored data.
A backup restores onto **the release it was taken from**: restore before upgrading, or roll back
first. A `config` backup is refused (restoring it would drop every row it left out).

**A restore loads only what this install's own backups uploaded.** Each backup records the SHA-256
of what it uploaded, and a restore checks every object against it before anything stops, refusing
one that differs — so whoever can write the bucket cannot hand the appliance a dump of their own.
A backup the install holds no record of — one taken by another VM (the one a rebuilt VM replaces,
a restore drill's source) — is refused naming `--unrecorded`, which loads it unchecked: give it
only for a backup you know you made, as a dump's statements run with the database owner's rights.

#### Backups kept on the appliance

A site whose backup store cannot be reached from the appliance — or that keeps no storage
credential on it — keeps the backups on the VM and **pulls** them over SSH into its own store:

```bash
ssh <user>@<vm> ssai-stow backup config --keep-local 7 --recipient age1…   # no destination: the latest 7 stay on the VM
ssh <user>@<vm> ssai-stow backup list                                       # the ones kept, marked local
ssh <user>@<vm> ssai-stow backup export <object> -o - > backup.tar          # stream one out
ssh <user>@<vm> ssai-stow backup run --output - --recipient age1… > now.tar  # or take one now and stream it out, no settings needed
ssh <user>@<vm> ssai-stow restore <object> --identity - --yes < backup.key   # restore one the VM keeps, in place
scp backup.tar <user>@<vm>: && ssh <user>@<vm> ssai-stow restore --input backup.tar --identity - --yes < backup.key && ssh <user>@<vm> rm backup.tar   # or give one back from your store
```

The scheduled backups, and the one an upgrade takes first, are kept on the VM's disk (encrypted, as
always, to the public keys given), the profile's latest N of them (`--keep-local`, 1 to 100); a
destination given later replaces this mode, and the backups already kept stay on the disk, still
listed as local: `ssai-stow` does not remove them, so pull what you need before leaving this mode,
and size the disk for them. Each streamed-out archive holds one backup (a tar of its
encrypted objects); `--json` names it on standard error with its SHA-256, so a script can check what
it stored. `restore --input` refuses an archive cut short or not of the release installed, and
refuses one another install streamed out unless given `--unrecorded`; it needs room on the VM for
the archive you copied and the copy it loads, so remove the archive after it. **Size the disk for
the kept backups**: they share the data partition, and when it fills, *Disk pressure* shortens the
audit and session history of every organisation — which frees nothing the backups take. **Test** in
the console has no destination to try in this mode.

**Restore drill** (monthly — an untested backup is a broken backup): build a scratch VM from the
secrets export (*Recovery playbook*, scenario 6), restore the latest backup onto it (`--unrecorded`:
the scratch VM did not take it), remove its backup settings straight away (`ssai-stow backup
config --remove`: from the restore on, its schedule would back its copy up into the production
destination), then sanity-check it and delete it. Record the wall-clock (your RTO) and the schedule cadence (your RPO).

### Disk pressure

The appliance checks its data partition every 10 minutes. At **75 %** it asks the admin API to
tighten retention to 15 days of history (unless retention is already shorter), at **90 %** down to the
7-day floor, and the console's login screen says so until use drops below it. `ssai-stow status`
shows the current use and the last request. History is stored in weekly blocks, so a tightened
retention frees its disk within a week. When the disk keeps filling, enlarge it on the hypervisor
or shorten retention in the console.

### Recovery playbook (appliance)

Scenarios from least to most severe:

1. **An update broke the VM** — the health gate falls back to the previous release within 10 minutes
   (*Updates & rollback*); `ssai-stow status` shows the failed boot, why, and where its
   diagnostics are kept. If it didn't fire: `ssai-stow rollback`.

   The gate does **not** fall back to a release that could not start against the database (a change
   older releases cannot run on came with the upgrade): it keeps the new system running and says
   why in `status`. Recovery is then yours, from the backup taken before the upgrade.
2. **Migration failed at boot** — admin-api does not exit on a migration error; it reports
   **not ready** and answers HTTP 503 `{"code":"MIGRATION_FAILED",...}` on every request that
   needs the database, so read the reason with `ssai-stow logs admin-api` (the public URLs stay
   down meanwhile; `ssai-stow health` says only that the boot or the health gate is not over, and
   the verbs below are refused until the gate has judged the boot). The database is left at the previous version as
   if the migration never ran. **Default: `ssai-stow rollback`** (safe — the old release knows
   the old schema). Or fix forward with a corrected release, or (last resort, with a verified off-VM
   backup) `reset-db` and restore.

   **A backup restores onto the release it was taken from, not onto a newer one.** The dump carries
   the schema *and* the record of which migrations produced it, so restoring onto another release is
   refused. Roll the OS back first, then restore.
3. **The front end can't get a certificate** — with `dns-cloudflare`, usually a token without
   *Zone → DNS → Edit* on the zone: give a new one with `sudo ssai-stow install --given - < token.yaml`
   (*TLS modes*). With `acme`, ports 80/443 must reach the VM and DNS must
   point at it. Let's Encrypt retries on a backoff.
4. **Lost SSH** — SSH is key-only and there is no password anywhere, so a lost key or SSH sources
   that leave you out are not repairable from inside: rebuild the VM from the secrets export and
   the latest backup (scenario 6). While you can still connect, change the sources before your
   address does (*Changing the SSH sources*). Keep a second administrator key somewhere safe.
5. **`ssai-stow` cannot reach the appliance's daemon** — restart the VM from your hypervisor's
   management interface. It is safe: the data, the install's settings and the certificates survive,
   and the boot finishes any job a reboot stopped.
6. **VM destroyed** — on a new VM made with the **exported secrets**, the restored data decrypts as
   before (upstream credentials, keys). `vm create` never replaces a seed it finds: run it from
   another directory (or `--out`), or move away the lost VM's seed first:

   ```bash
   age --decrypt -i secrets.key streamscope-secrets.age > secrets.yaml
   # with 2026.11.89 or later and an export taken before it: add the line `export: true` (see below)
   # the backup's release: v<version>, or v<version>-r<N> for a revision N of 2 or more
   docker run --rm ghcr.io/norvexlabs/streamscopeai-installer:v<version> > streamscopeai.sh
   env STOWAGE_PINNED=1 sh streamscopeai.sh vm create --secrets secrets.yaml …   # same release as the backup; not --tls byo
   ssh <user>@<vm> sudo ssai-stow install --given - < byo.yaml   # if it served byo: project, tls of cert and key as PEM (§ D)
   ssh <user>@<vm> ssai-stow backup config --destination … --rclone-config - --recipient age1… < rclone.conf
   ssh <user>@<vm> ssai-stow backup list
   ssh <user>@<vm> ssai-stow restore <object> --unrecorded --identity - --yes < backup.key   # the lost VM's backup
   ```

   From 2026.11.89 on an export carries the top-level line `export: true` (beside `project:`), and
   only a file with it makes the new VM wait for its data. **Rebuilding with 2026.11.89 or later from
   an export taken with an earlier release**, add that line to the decrypted `secrets.yaml` first.
   Without it the file is taken as a new install's secrets: the installer refuses it when it holds
   values only an export carries (the provisioned accounts, the `internal` front's local CA), and
   otherwise makes a plain install that provisions an empty database and backs it up at once. Never
   take the refusal's other way on, removing those values: that makes the same plain install. A release before 2026.11.89 refuses the line and needs none:
   rebuild with it from the export as it is. Once you run 2026.11.89 or later, export the secrets
   again: the new file carries the line.

   The new VM starts unprovisioned and says so in `status` (`awaiting its data`) until the restore
   loads the data, so nothing is created on the empty database, and it takes **no backup** meanwhile
   — neither the schedule's nor an upgrade's — so the empty machine never lands beside the lost one's
   backups. In the `acme` and `dns-cloudflare` modes its front stays stopped too, its routes not
   served, until the restore puts the lost VM's certificates back (`status` says the front waits;
   `ssai-stow provision` ends the wait without them). A lost VM that kept its backups on itself is
   restored from your own copy instead: `scp backup.tar <user>@<vm>:`, then `ssh <user>@<vm>
   ssai-stow restore --input backup.tar --unrecorded --identity - --yes < backup.key` (the private
   key never lands on the VM), and remove `backup.tar` after it. Restore
   before flipping DNS, verify, then flip. Without backups **and** the secrets export, you
   re-provision from scratch and audit history is lost — which is why exporting the secrets and
   running off-VM backups is non-negotiable.

### `ssai-stow` reference

On the VM (over SSH):

| Command | Does |
|---|---|
| `ssai-stow --version` | The release this installer carries, and the Stowage release that built it |
| `ssai-stow describe [--json]` | What that release offers, read with no install: its default registry and its routes |
| `ssai-stow status [--json]` | The release and channel, the install's state, each route's URL, the advanced settings in effect, the system booted (active / passive / recovery), the last failed boot, the disk and its pressure, the services; `--json` also lists every setting the install records |
| `ssai-stow health [--json]` | Ready, or why not — the health gate's check, from inside the VM, even when the public URLs are down; until the boot is over and the health gate has judged it, not ready with that reason and no check |
| `ssai-stow ps [--json]` | The services, their state and health; a service that is down is named with its exit code, the signal, whether its memory limit killed it, and that limit (`status` says the same) |
| `ssai-stow logs <service> [--tail N]` | A service's last lines (default 200, at most 5000) |
| `ssai-stow restart \| stop \| start <service>` | One service |
| `ssai-stow events [--after N] [--follow]` | The appliance's journal: jobs, reboots, boots, the health gate's verdicts, the backup settings the console changed |
| `ssai-stow updates [--channel C] [--version V]` | A newer release, with its changelog |
| `ssai-stow upgrade [--yes] [--channel C] [--version V] [--no-reboot] [--skip-backup] [--set KEY=VALUE]…` | Back up, write the passive slot, reboot into it after 30 s; `--set` (or `--answers`) gives an input the new release adds, which its changelog names |
| `ssai-stow rollback [--yes]` | Reboot into the passive system: back to the release the last upgrade replaced |
| `ssai-stow reboot \| shutdown [--drain-secs N]` | Drain (default 30 s, at most 600), then reboot / power off |
| `ssai-stow backup config \| run \| status \| list \| verify \| export` | Backups (see *Backup & restore*); `backup config --lock` / `--unlock` keeps the settings from the console or gives them back; `--keep-local N`, `backup run --output` and `backup export` keep and stream them (see *Backups kept on the appliance*) |
| `ssai-stow restore <object> [--identity FILE\|-] [--yes] [--unrecorded]` | Load a backup into the database; `--unrecorded` loads one this install did not take (see *Backup & restore*) |
| `ssai-stow restore --input FILE --identity FILE\|- [--yes] [--unrecorded]` | The same, from an archive `backup export` or `backup run --output` streamed out (`--input -` reads it from standard input, with `--identity FILE` and `--yes`); `--yes` whenever standard input is not a terminal |
| `sudo ssai-stow registry-login FILE\|- \| --remove` | Record or remove the VM's own registry login (§ A) |
| `ssai-stow secrets export --recipient age1… [-o FILE\|-]` | The install's secrets, encrypted, for disaster recovery |
| `ssai-stow secrets rotate AUTH_SECRET [--stage \| --finish]` | Rotate the signing secret (see *Rotating `AUTH_SECRET`*) |
| `ssai-stow secrets rotate INTERNAL_SERVICE_SECRET [--yes]` | Replace the internal service secret in one pass (see *Replacing `INTERNAL_SERVICE_SECRET`*) |
| `ssai-stow network [set \| confirm \| revert \| reset]` | The network settings (see below) |
| `ssai-stow ssh-allow [set CIDR,… \| confirm \| revert]` | The sources SSH accepts (see *Changing the SSH sources*) |
| `ssai-stow provision [--set KEY=VALUE]…` | Run provisioning again (idempotent); `--set` corrects a value it recorded (§ E) |
| `sudo ssai-stow install [--set KEY=VALUE]… [--tls …] [--domains …] [--cert … --key …]` | Change the install's settings (see below); on a VM without an install, make it |
| `sudo ssai-stow install --given FILE\|-` | The same from a YAML file — `project: streamscopeai`, `inputs` of `KEY: value`, `tls` of `cert`, `key`, `ca` as PEM — read from a file or standard input, keeping a secret off the command line; how `vm create`'s `.given` file is delivered. The Docker install takes it too, and `k8s install` / `k8s upgrade` (without `tls`) |
| `ssai-stow reset-db [--yes] [--no-provision]` | **Destructive.** Wipe the database and the gateway's buffers (certificates kept), start again as first installed, with new passwords. Not a routine operation |

`--yes` skips a confirmation and is required without a terminal.

### Changing the install settings

The answers given at install, the domains, the TLS mode and the advanced settings of § E are changed
by running the install again over SSH:

```bash
ssh -t <user>@<vm> sudo ssai-stow install --set API_DOCS_PUBLIC=false
ssh -t <user>@<vm> sudo ssai-stow install --set METRICS_ALLOW=10.0.0.0/8
ssh -t <user>@<vm> sudo ssai-stow install --domains console=admin.new.example.com
```

It changes what it is given, and only that, logs each change, then brings the stack up again and
runs provisioning. An advanced setting given empty (`--set RUST_LOG=`) goes back to its default.
`ssai-stow status` lists every advanced setting in effect. The network settings and the backups
are separate (below, and *Backup & restore*): an install re-run never changes them.

### Changing the network settings

The address, gateway and DNS servers supplied at `vm create` are the appliance's **starting**
configuration, not a fixed one. Change them on a running VM from the console (**Platform →
Appliance → Network**) or over SSH:

```bash
ssh <user>@<vm> ssai-stow network                              # what it is now, and what set it
ssh <user>@<vm> ssai-stow network set --mode static \
      --address 192.168.1.50/24 --gateway 192.168.1.1 --dns 192.168.1.1,1.1.1.1
ssh <user>@<vm> ssai-stow network confirm                      # keep it (see below)
```

Set `--mode dhcp` to go back to automatic addressing; `--dns` (up to 4 servers) works in either mode
and, with DHCP, replaces the lease's resolvers. `--address` and `--gateway` are IPv4. `--ipv6` turns
IPv6 on in either mode (router advertisements, and DHCPv6 with `--mode dhcp`), with an optional static `--address6 A/P`
beside them and its `--gateway6 G`; without it the appliance has no IPv6, and an IPv6 `--dns` server is
refused. `ssai-stow network` shows the IPv6 addresses and routes too.

> **A change you can't confirm is undone for you.** Changing the address moves the appliance, which
> cuts the very session you are changing it from. So an **addressing** change is applied on a timer:
> unless you confirm it within the window (90 seconds by default, `--revert-secs`, 30 to 3600), the
> appliance restores the previous settings by itself — also across a restart or a reboot inside the
> window. Confirm from the console banner or with `ssai-stow network confirm` — if you can't
> reach the appliance at its new address, do nothing and it comes back. `ssai-stow network
> revert` undoes it at once. A **DNS-only** change cannot strand anyone, so it applies straight away
> with no confirmation (`--no-revert` does the same for any change, at your own risk).

A change that cannot be applied is refused rather than half-made: an address or a default route that
never reaches the interface within 10 seconds restores the previous settings and reports the failure
instead of leaving the appliance in between. Invalid combinations are refused before anything is
touched, naming what is wrong — a gateway outside the address's own subnet, a network or broadcast
address, a loopback or link-local address.

Settings changed here **outrank the ones given at `vm create`** and survive reboots and upgrades.
`ssai-stow network reset` (console: **Reset to install settings**) drops them and returns the
appliance to the `vm create` configuration — confirmed on the same timer, so it too comes back if you
can no longer reach the appliance afterwards.

Two things the appliance cannot do for you: the **DNS records** for its hostnames still point at the
old address, so update them to match; and with `--tls acme`, the new address must be reachable before
the next renewal.

### Changing the SSH sources

The sources SSH accepts (`vm create --ssh-allow`) are changed on a running VM over SSH (not from
the console):

```bash
ssh <user>@<vm> ssai-stow ssh-allow                                  # what they are, and what set them
ssh <user>@<vm> ssai-stow ssh-allow set 203.0.113.0/24,2001:db8::/48  # replace them
ssh -S none <user>@<vm> ssai-stow ssh-allow confirm                  # keep it, over a NEW connection
```

`set` replaces every source (each with its prefix; `0.0.0.0/0,::/0` accepts every source), and the
change is undone unless confirmed within its window (90 seconds by default, `--revert-secs`, 30 to
3600) — also across a restart or a reboot inside the window. Confirm over a **new** SSH connection
from where you will connect from now on: that proves the new sources let you in (`-S none` keeps
SSH from reusing the connection that ran `set`, which stays open either way). `ssai-stow ssh-allow
revert` undoes it at once. A change confirmed here **outranks** `vm create --ssh-allow` and survives
reboots and upgrades (a rollback to a release before 2026.11.93 boots with the `vm create` sources
again). To move to an address you do not have yet, set the old and the new together,
confirm from the new, then set the new alone.

### Duplicate an install (clone)

The same disk image serves every instance; per-install identity is what `vm create` is given. To
stand up another instance, run `vm create` again with its own host name, domains and answers. **Each
instance has its own independent, fresh database and its own secrets** — there is no DB sharing or
replication.

---

## E. Settings & environment reference

- **Per-tenant settings** — DB-backed, edited live in the admin UI with no restart (retention,
  content logging, rate limits, web search, feature toggles). Covered in the
  [Admin Guide](ADMIN_GUIDE.md).
- **Process settings** — the ~80 edge/proxy tuning knobs are surfaced in the admin
  **Settings → System** tab (super-admin), centrally editable; overrides apply on the next
  restart. That tab is the supported route for all of them, on every deployment shape. A minority
  are read once at startup and so cannot be changed there. Of those, the ones with a legitimate
  reason to differ per deployment are **advanced settings** of the installer — never asked, set
  only when you give them:

  | Shape | How to set one |
  |---|---|
  | VM | `ssh -t <user>@<vm> sudo ssai-stow install --set KEY=value` (or `vm create --set` at install) |
  | Docker | `<dir>/ssai-stow --dir <dir> --set KEY=value` (or `--set` on the first install) |
  | Kubernetes | the chart value named under each setting below, in your `--values` file |

  On the VM and Docker `status` shows each one in effect; given empty, it goes back to its default. The advanced settings
  are `AUTH_MODE`, `FORWARD_AUTH_ADDRESS`, `FORWARD_AUTH_URI`, `AUTHELIA_LOGOUT_URL`,
  `HEADER_AUTH_TRUSTED_PROXY`, `HEADER_AUTH_TENANT_SLUG`, `HEADER_AUTH_TRUST_TENANT_HEADER`,
  `ALLOW_OIDC_CLAIM_EXCHANGE`, `API_DOCS_PUBLIC`, `PROXY_CORS_ORIGIN` and `RUST_LOG`. The rest are fixed by the deployment and are deliberately not
  settings you supply: listen ports, storage paths, edge-connection timeouts and CPU sizing, all of
  which derive from the machine and can only break the deployment if changed.

**Generated secrets** — made by the installer at the first install, kept by it (the VM's and Docker's
install directory, the Kubernetes release's Secret), never typed by you:

| Secret | Purpose |
|---|---|
| `ENCRYPTION_KEY` | Encrypts upstream API keys at rest. Permanent: rotating it would leave stored credentials unreadable |
| `AUTH_SECRET` | Signs sessions and tokens. Rotated with `secrets rotate` (see *Rotating `AUTH_SECRET`*), which holds the incoming or outgoing secret in a verify-only second slot while a rotation is under way |
| `INTERNAL_SERVICE_SECRET` | Authenticates the platform's own services to the admin API. Replaced in one pass with `secrets rotate INTERNAL_SERVICE_SECRET` on Docker and the VM (see *Replacing `INTERNAL_SERVICE_SECRET`*) |
| `EDGE_TOKEN` | Authenticates the gateways to the admin API |
| `POSTGRES_PASSWORD` / `POSTGRES_APP_PASSWORD` | The database's migration and runtime roles (bundled database) |

**Install answers** (asked on every shape; `--set` or `--answers` to give them up front):

| Input | Purpose |
|---|---|
| `SETUP_ADMIN_EMAIL` | The platform (SYSTEM) super-admin. Required |
| `TENANT_NAME` / `TENANT_SLUG` | The organisation to create (default `Default` / `default`); an empty slug creates none |
| `TENANT_ADMIN_EMAIL` | Its administrator (default: the platform administrator's address); empty skips it |
| `METRICS_ALLOW` | The sources allowed to scrape metrics, as addresses or CIDR prefixes (VM and Docker; see *Monitoring*) |

Provisioning stops there: everything inside the organisation — users, providers, workspace grants,
API keys, MCP servers, policies — is set up in the console by its administrator (Admin Guide,
*Getting started*).

Provisioning generates the passwords of the accounts it creates and records them, with an operator
key and an organisation key: in `credentials.txt` on the VM and Docker, in the Secret
`<release>-stowage-provision` on Kubernetes (§ F). Each later run is handed them back. A key revoked
in the console is replaced on the next run; when a password recorded there no longer signs in (it
was changed in the console, or the database was restored from another install), or the account
exists and none is recorded for it, provisioning stops and names the account: give its current
password with `provision --set KEY=VALUE` (`k8s provision --set` on Kubernetes). An account that
signs in through an identity provider has no password to give: provisioning then asks for a key
of the organisation's `installer` service account, given as `--set TENANT_AK=…` (`OPERATOR_AK` for
the platform administrator). `--set KEY=` drops a recorded value: the next run generates it anew for
an account it creates, and stops for one that exists.

### Extensions: web search and the prompt-injection classifier

Two services that the gateway can use are not part of the product. Each is a separate extension,
released on the same registry and installed with its own installer:

| Extension | What it serves | Installer image (`docker run`) | Installer command (day-2) |
|---|---|---|---|
| Web search | A self-hosted SearXNG metasearch engine, behind the built-in web tool | `ssai-searxng-installer` | `ssai-searxng-stow` |
| Prompt-injection classifier | A text-classification service (Hugging Face Text Embeddings Inference with a prompt-injection model baked in — Horizon-Labs prompt-injection-guard by default — fully offline) that the guardrail uses to screen untrusted text | `ssai-classifier-installer` | `ssai-classifier-stow` |

Fetch an extension's installer exactly as you fetch the product's (§ A, *Getting the installer*),
with its app name:

```bash
docker run --rm ghcr.io/norvexlabs/ssai-searxng-installer:latest > ssai-searxng.sh
docker run --rm ghcr.io/norvexlabs/ssai-classifier-installer:latest > ssai-classifier.sh
```

An extension is connected in the console, not at install:

1. **Install the extension** and note the endpoint it prints.
2. **If that endpoint is on your private network**, the platform super-admin lists it on the
   `extensions` egress list (Settings → Egress, *Internal-egress posture* below) — by host name,
   address or prefix. A public endpoint needs nothing.
3. **An organisation administrator sets it**: the web-search backend (SearXNG) under MCP Gateway →
   Web, the classifier under Settings → Guardrail. Each organisation sets its own; there is no
   platform-wide default. The built-in web tool is granted to a workspace in the console too.

Web search needs no extension when an organisation uses **Staan**, a European web search API, as its
backend: it sets its own Staan API key in the console, and the gateway and the admin API (which runs
the console's test search) then need outbound HTTPS to `api.staan.ai` (a public address — nothing to list on an egress list; open it on your firewall if
outbound traffic is filtered).

The classifier extension ships several models in one image and serves the one its
`CLASSIFIER_MODEL` install input names (`sh ssai-classifier.sh --set CLASSIFIER_MODEL=horizon-small`,
or `k8s install --set …`; set it again to change models):

| `CLASSIFIER_MODEL` | Model | Languages | Memory (peak; 2-CPU limit) | Longest input |
|---|---|---|---|---|
| `horizon-base` (default) | Horizon-Labs prompt-injection-guard, 308M | multilingual | 2.3 GiB; 2.1 GiB | 2,048 tokens |
| `horizon-small` | Horizon-Labs prompt-injection-guard small, 141M | multilingual | 1.2 GiB; 1.1 GiB | 2,048 tokens |
| `protectai-v2` | ProtectAI deberta-v3-base-prompt-injection-v2 | English | 1.3 GiB; 1.3 GiB | 512 tokens |

The gateway reads what the served model accepts from the endpoint itself and sizes what it sends
to fit, so no guardrail setting changes with the model. On CPU a model reads about one token per
millisecond on two cores, and the gateway sizes each request to finish within half the
organisation's detector timeout: a long page is read in that many requests, one after another, so
give the service 2 vCPUs or more where fetched pages are long and the guardrail enforces (the Admin
Guide covers the timeout itself).

An organisation can use a hosted prompt-attack detector instead of the extension — Lakera Guard,
Azure AI Content Safety Prompt Shields, Google Cloud Model Armor or AWS Bedrock Guardrails — set with
its credential under Settings → Guardrail (the Admin Guide covers each). Nothing is installed for it:
the gateway and the admin API (which runs the console's Test Classifier) need outbound HTTPS to the
vendor's host, and Model Armor's also to `oauth2.googleapis.com` for its access token — public
addresses, nothing to list on an egress list; open them on your firewall if outbound traffic is
filtered. Every text screened then leaves for that vendor.

The endpoint must be one the gateway can reach. An extension installed on Docker in loopback mode
prints `http://127.0.0.1:<port>`, which is the host's loopback, not the gateway container's: install
it with a domain (its front then serves it over TLS, to the addresses its allow input holds), or give
the gateway an address of the host it can reach.

On Kubernetes an extension installed in the cluster is reached at its service URL,
`http://<service>.<namespace>.svc:<port>` — a private address, so list it (step 2). With
`networkPolicy.enabled`, its port must be listed in `networkPolicy.extraEgress` unless it is 80 or
443.

**Public URLs** (per-tenant, set in Settings → Defaults; SYSTEM holds the platform default):
`proxy_public_url`, `admin_public_url`, `api_public_url` — used for quickstart snippets, OIDC
callbacks, MCP OAuth metadata, and CORS allowlists. On a fresh deploy sane defaults are
derived from the configured hostnames; operator changes in the UI win on every boot.

**Guessing automation keys is throttled by source address**
(`AUTOMATION_KEY_IP_RATE_LIMIT_MAX`, default 60 per rate-limit window; `0` turns it off). What is
counted is how many *different* keys one address has failed to authenticate with — not how often it
has failed. So a client left running with a revoked or mistyped key never trips it, however long it
runs, and one broken integration cannot throttle a site that shares its outbound address; but
somebody working through candidate keys is cut off after 60 of them, and sees `429` rather than
`401`. A key presented while the database is unreachable cannot be checked: it is answered `503`
`maintenance_in_progress`, never refused as revoked, but it counts as a key that failed — so an
address presenting more than 60 different keys during an outage stays throttled for the rest of the
window after the database is back. Browser sign-ins are untouched: they are signed-in sessions, not
automation keys.

**The gateway's public discovery documents are throttled by source address**
(`PUBLIC_METADATA_RATE_LIMIT_MAX`, default 600 per `PUBLIC_METADATA_RATE_LIMIT_WINDOW_SECS`,
default 300 seconds; `0` turns it off). Two documents have to be readable before a caller holds any
credential, because they are how a client learns which credential to present: the sign-in
information for an MCP endpoint, and an A2A agent's card. Both look up the endpoint they were asked
for, so an anonymous caller can drive that lookup as fast as it can open connections. The cap bounds
that, and the two documents share one budget per address — otherwise a caller cut off on one would
simply move to the other. Keep it generous: many users can sit behind one address. It is counted per
gateway replica, and a caller over the cap sees `429`.

**How the address of a caller is determined** (`TRUSTED_PROXY_HOPS`, default 1 — one reverse proxy
in front). This governs both throttles above and the address recorded in the audit trail. Callers
reach you through a reverse proxy, which records where it received each connection from; the setting
says how many such proxies are yours, so the gateway can tell the part of that record its own
infrastructure wrote — which a caller cannot forge — from the part the caller supplied. The appliance
and the Docker deployment put exactly one proxy in front (their TLS front end, in every mode), and so
does the Kubernetes chart (the Ingress), so the default is correct unless you add your own load
balancer or CDN in front of that. It is the same on the console/API service and the gateway — it
describes your network, not one service's policy.

Requests made through the console are attributed to the person using it, not to the console
service: the console passes on the address it was reached from, and the API counts it as one more
proxy of yours. This assumes the console and the API sit behind the **same** number of proxies. If
you put an extra proxy in front of the console only — an authenticating proxy, a WAF — console
requests are attributed to the address of the proxy in front of it instead of the person's, so the
whole console shares one sign-in limit and one address in the audit trail. Put such a proxy in front of both, or in front of neither.

**Internal-egress posture** — which private-network destinations the platform may call. By
default it reaches none: an address in a private range (RFC 1918, loopback, link-local, unique-local
and site-local IPv6, the local-use NAT64 prefix `64:ff9b:1::/48` — typed as an IP literal or reached
through a host name that *resolves* there) is refused on
every outbound path, so nobody inside an organisation can point a provider, an MCP server,
`web_fetch` or an A2A agent at your internal infrastructure. Public destinations always pass. The
cloud metadata endpoint (e.g. `169.254.169.254`) is refused **always**, whatever a list says. On an
IPv6-only network whose DNS64 translates into the local-use NAT64 prefix, every public name resolves
inside `64:ff9b:1::/48`: list that prefix on each kind of outbound call the deployment makes (the
well-known prefix `64:ff9b::/96` needs nothing — its embedded IPv4 address is checked instead).

The platform super-admin opens what a deployment needs in the console, **Settings → Egress** (the
SYSTEM tenant, at `https://<console-host>/system`), or with `PATCH /api/v1/admin/global/egress` and an operator key. There is one list
per kind of outbound call, each empty by default; an entry is

- `*` — every private address;
- an IP address or a CIDR prefix — `10.20.0.15`, `10.20.0.0/16`, `fd00::/8`;
- a host name — exactly that name (`vllm.corp.lan` does not cover `a.vllm.corp.lan`); listing a name
  trusts what your DNS answers for it.

A change applies to every new connection, on every gateway and in the console's own checks, within
seconds and with no restart, on every deployment shape — a connection already carrying a request
(a streamed answer, an open notification stream) runs to its end — and is recorded in the platform
audit trail.
No list is per organisation, and an organisation administrator cannot change one.

| List | What it covers | Who supplies the address | Risk of listing more than you need |
|---|---|---|---|
| `llm` | Model providers: requests, the server check, model discovery, replica endpoints, engine gauges | An organisation administrator | Moderate: an administrator could probe the listed range from the gateway |
| `mcp` | MCP servers and their sign-in (OAuth) endpoints | An organisation administrator | Moderate |
| `a2a` | A2A agents and their cards | An organisation administrator | Moderate |
| `oidc` | Identity providers (discovery, signing keys, token exchange) | An organisation administrator (its sign-in settings) | Moderate |
| `extensions` | The web-search backend and the guardrail classifier | An organisation administrator | Moderate |
| `upstream_token` | The sign-in endpoints an Azure OpenAI (Entra ID) or Google Vertex AI provider exchanges its stored credential at | A fixed list of Microsoft and Google endpoints | Low reach, but the request carries a live credential: list only a private stand-in |
| `web` | The `web_fetch` tool | Any end user, or a model | High: list only what users may read |
| `cimd` | An MCP client's published details | **Anyone, without signing in** | Highest: an anonymous caller makes the gateway fetch from the listed addresses |

A deployment that is entirely internal lists its own services and nothing else: a typical one lists
the vLLM servers on `llm` (`vllm.corp.lan`, or `10.20.0.0/24`), the MCP servers on `mcp`, the
identity provider on `oidc`, and the extensions on `extensions`, leaving `web` and `cimd` empty.
Mixing internal and public destinations needs nothing more: public addresses always pass, so an
internal MCP server next to a public one (GitHub's, say) needs only the internal one listed.
Prefer host names and narrow prefixes over `*`.

Private services usually present certificates from an internal CA: import it in the *Trusted CAs*
panel of Settings → System (SYSTEM super-admin). The console's own checks use it at once; a running
gateway uses it after its next restart (on Docker, `ssai-stow restart proxy`).

**An AD FS on your network, for sign-in and app connections.** An organisation can sign in with AD
FS, and can let applications such as LibreChat send their users' AD FS tokens to the gateway (*app
connections*, Admin Guide). In both cases only the console's admin service talks to AD FS: at each
sign-in, and for app connections to read AD FS's signing keys every 5 minutes. The gateways never
call AD FS — they receive the keys with their configuration — so a gateway in another network zone
needs no route to it. When AD FS is on a private address, or has a certificate from your own
authority:

| What you allow | Where | Why |
|---|---|---|
| The AD FS host name (for example `adfs.corp.example.com`) or its address | The `oidc` list, Settings → Egress | Without it, every call to AD FS on a private address is refused. An app connection then says "the address is refused by the gateway's outbound rules". |
| The certificate authority that issued AD FS's certificate | *Trusted CAs*, Settings → System | AD FS usually has a certificate from the company's own authority. The admin service uses an imported authority at once, with no restart. |

Your firewall must also let the admin service reach AD FS on the port of its issuer URL (usually 443).

**The gateway's allowed browser origins** (`PROXY_CORS_ORIGIN`, default empty: any origin) and the
**log filter** (`RUST_LOG`) are advanced settings on the VM and Docker; on Kubernetes the log filters
are `adminApi.rustLog` / `proxy.rustLog`, and the origins a `proxy.extraEnv` entry. **The public API
reference** (`API_DOCS_PUBLIC`, default on) serves the interactive API documentation at `/api/docs`
without signing in; set it `false` on a deployment that should not advertise its API (on Kubernetes,
an `adminApi.extraEnv` entry).

**The proxy that authenticates a proxy-authenticated deployment** (`HEADER_AUTH_TRUSTED_PROXY`,
default empty; **required** with `AUTH_MODE=header`). In that mode Streamscope accepts the
`X-Auth-Request-*` headers as proof of who the caller is, because a reverse proxy in front is
supposed to have already checked. That is only true if the proxy is genuinely the only way in — and
"in" includes the **API hostname**, not just the console: both answer on public addresses, and the
API is where a session is minted. Anything that can reach it while this mode is on can sign in as
any existing account, with no credential.

Streamscope cannot see whether the proxy is there, so it asks you to say so: set this to the name of
the proxy that authenticates your users (for example `authelia`). Setting it asserts that this
deployment is reachable only through it. The admin API refuses to start in proxy-authenticated mode
without it, and the Kubernetes chart refuses to render — deliberately, because the failure it
prevents is silent. Set it on Kubernetes via the Helm `adminApi.headerAuthTrustedProxy` value. If
you want single sign-on without putting a proxy in front, use OIDC with the standard mode instead;
that path verifies the provider's signature itself and needs none of this.

**Which tenant a proxy-authenticated deployment serves** (`HEADER_AUTH_TENANT_SLUG`, default empty;
`HEADER_AUTH_TRUST_TENANT_HEADER`, default `false`). These apply only with `AUTH_MODE=header`, where
a reverse proxy in front of Streamscope authenticates the user and passes their identity in
`X-Auth-Request-*` headers. That proves *who* somebody is; it says nothing about *which tenant* they
belong to — and the tenant determines what they can reach, so it must not be something a caller can
name. Set `HEADER_AUTH_TENANT_SLUG` to the tenant your deployment serves; leave it empty to serve the
system tenant.

If one deployment fronts several tenants and your reverse proxy sets `X-Tenant-Slug` itself,
per vhost, set `HEADER_AUTH_TRUST_TENANT_HEADER=true` to let that header choose. **Only do this if
the proxy overwrites the header rather than passing the caller's through** — nothing inside
Streamscope can tell the two apart, which is why it is your assertion to make. `HEADER_AUTH_TENANT_SLUG`
always wins where both are set.

**On the VM appliance and Docker, only your authentication service can set the tenant.** The built-in
TLS front end strips `X-Tenant-Slug` from every inbound request, then copies back the one your
forward-auth service answers, so with `HEADER_AUTH_TRUST_TENANT_HEADER=true` that service chooses the
tenant and a caller cannot steer it, on the console or the API hostname. Where one tenant is
served, pin `HEADER_AUTH_TENANT_SLUG` instead. The console passes on the tenant your proxy set,
never the one its own address names: a page opened under another tenant's address moves to the
tenant the deployment answered for, and anything else sent there is refused.

This matters more in proxy-authenticated mode than it first appears, because in that mode there is no
per-tenant session to constrain anyone. Signing in normally issues a session bound to one tenant and
scoped so a browser will not even send it to another. Proxy-authenticated mode has no session: the
identity headers are the credential, presented afresh on every request, so the tenant is decided per
request — and with the trust setting on and no pinned slug, it is decided by the address bar.

A user does not thereby reach *every* tenant: they land in one only if that tenant's allowed email
domains admit their address and one of its console group mappings matches the groups their
authentication service asserts, and are refused otherwise. But one authentication service asserts the
same groups everywhere, so in practice that is every tenant configured to accept those groups. Note
the refusal is not free either — being refused for want of a matching group **revokes** an existing
account in that tenant. Pinning `HEADER_AUTH_TENANT_SLUG` avoids the whole question: it wins wherever
both are set. On Kubernetes they are the Helm `adminApi.headerAuthTenantSlug` /
`adminApi.headerAuthTrustTenantHeader` values.

**Turning proxy-authenticated mode on for the VM appliance or Docker.** Set `AUTH_MODE=header`
together with `HEADER_AUTH_TRUSTED_PROXY` and `FORWARD_AUTH_ADDRESS` (the authentication service, as
`[http[s]://]host[:port]` reachable from the deployment; `FORWARD_AUTH_URI` sets the path it is asked
at, and `AUTHELIA_LOGOUT_URL` where the console's sign-out sends the browser):

```bash
sudo ssai-stow install --set AUTH_MODE=header --set HEADER_AUTH_TRUSTED_PROXY=authelia \
  --set FORWARD_AUTH_ADDRESS=authelia:9091 --set FORWARD_AUTH_URI=/api/authz/forward-auth
```

The built-in TLS front end performs the check: it removes any `X-Auth-Request-*` and `X-Tenant-Slug`
a caller sent, asks the authentication service, and forwards only the identity that service
returned. That strip happens on every request to the console and API hostnames regardless of which
sign-in mode you run, so setting `AUTH_MODE=header` without an address does not fall back to trusting
the caller — it signs nobody in. Requests to the **gateway** hostname are untouched: they
authenticate with API keys and never carry an identity header.

**The check covers the whole API hostname, including its machine-facing paths.** Automation keys,
the `ssai` CLI's own endpoints, and the MCP OAuth discovery and token endpoints all answer on
that hostname and carry no browser session, so your authentication service will reject them unless
you exempt them. Add bypass rules for `/api/v1/cli/*`, `/.well-known/*` and `/oauth/*`, or your
authentication service's equivalent, before switching the mode on. This applies equally on
Kubernetes.

On Kubernetes the equivalents are `adminApi.authMode` and `adminApi.headerAuthTrustedProxy`, but
**the stripping is yours to arrange** — the chart adds no authentication to the ingress and does not
remove inbound headers. Put your authenticator in front of both the console and API hosts, and
configure it to discard any inbound `X-Auth-Request-*` and `X-Tenant-Slug` before setting its own.
Without that, anything that can reach either host can sign in as any account.

**Asserted-identity provisioning** (`ALLOW_OIDC_CLAIM_EXCHANGE`, default `false`). Streamscope
signs users in by verifying the identity provider's signature itself, and needs nothing enabled to
do so. This setting additionally lets another internal service assert an identity on its own word —
both for **console** admins and for **portal** users — useful only where you already provision
accounts from your own verified identity source. Leave it off; while off neither path is available.
Set it on the VM and Docker with `--set ALLOW_OIDC_CLAIM_EXCHANGE=true`, and on Kubernetes as an
`adminApi.extraEnv` entry.

**Media size limit** (`EDGE_BLOB_MAX_MB`, default 32). The largest media file — a generated image,
an audio clip, an uploaded document — that is kept in the audit trail when an organization enables
media storage; each organization's own media size setting is held to it, and a larger file is
recorded as a stripped placeholder. The admin API and every gateway read it at startup and must
agree. It is fixed at its default on the VM appliance and the Docker deployment; on Kubernetes it can
be changed by setting the same value as an entry in both `adminApi.extraEnv` and `proxy.extraEnv`. A
higher value costs memory on both while a large file is in transit: keep it well under each
service's memory limit.

**Request size limit** (`MAX_BODY_SIZE_BYTES`, default 33554432 — 32 MiB, which covers the
largest requests coding agents send). A larger request is refused with 413 before it is read
further. Providers accept larger requests (Anthropic's Messages API takes up to 128 MB). Change it in
**Settings → Advanced** (super-admin); it applies on the next restart.

**Request memory** (`REQUEST_MEMORY_MIB`, unset by default). The gateway holds several copies of a
model request while it handles it — up to about six times its size when it translates it to another
provider's protocol — so the model requests (and token counts) a gateway handles at once share one
memory budget: a request holds what it has sent while it uploads, six times its body once it is
received, and three times while its answer streams and until the gateway has written the request's
audit record to its audit buffer on disk. A request that would need
more than is free is answered, once its upload is received, with 429 and `Retry-After: 1`, which
coding agents and the providers' SDKs retry, rather than a burst of large requests taking the
gateway past its memory limit, or records waiting for the audit buffer taking it there. The budget
bounds model request bodies only: MCP, A2A, media and pass-through requests keep their own size
limits, and the response cache, the session detector, web fetches and the answers the gateway
buffers have their own. Unset, the budget is 35 % of the gateway's memory limit, or 1 GiB when it
has none (never below 64 MiB, a value set included): about 280 MB on a host at the minimum size (800
MB for the gateway), 360 MB on a Kubernetes replica at its default 1 GiB limit. Half the largest
body the whole budget admits also caps the request size limit, so a request at the limit is served
beside others rather than only on an idle gateway: just under 15 MiB on a gateway with 512 MB of
memory, about 23 MiB on a host at the minimum size, just under 30 MiB on a 1 GiB replica (coding
agents' requests stay under 12 MiB). The gateway logs the limit it applies when it starts. Raise the
gateway's memory limit (or run more replicas) when requests are refused for memory (alert
[StreamscopeRequestMemoryRefusals](#streamscoperequestmemoryrefusals)); set `REQUEST_MEMORY_MIB` in
**Settings → Advanced** only to give the budget a share other than 35 %, within the memory limit; a
gateway picks a change up when it restarts.

**Response-cache capacity** (`RESPONSE_CACHE_MAX_MB`, unset by default: 15% of the gateway
replica's memory limit, or 256 MB when it has none; `0` refuses every store;
`RESPONSE_CACHE_MAX_ENTRIES_PER_TENANT`, default 2000). The response cache is in-memory on each
gateway replica, so these bound how much RAM it may hold: the first is the total across all tenants
on one replica, the second stops any single tenant filling it. Left unset, the first grows with the
replica's memory limit. Cached answers never survive a
restart — a fresh replica simply recomputes. Whether caching is used at all is a tenant decision
(Admin Guide → Response cache); these only cap what the process will hold when it is. Raise them on
a memory-rich host serving heavily repeated traffic; when the ceiling is reached, responses are
still served normally and simply not stored, which the audit trail records.

**Session-tracking capacity** (`SESSION_DETECTOR_MAX_MB`, unset by default: 10% of the gateway
replica's memory limit, at least 32 MB, or 256 MB when it has none; `0` sets no ceiling). Each
gateway replica remembers the recent turns of every conversation it serves, so that the next turn of
a conversation that names no session of its own is recognised and joins it. The turns of one
conversation share what they have in common, so a long session costs little more than its newest
turn. Past the ceiling the conversations of the users least recently active are forgotten first; a
forgotten conversation that names no session of its own continues as a new session. The record survives a restart. Left unset, the
ceiling grows with the replica's memory limit; raise it on a replica serving many users with long
agent sessions.

### Monitoring — Prometheus metrics

Both services expose a Prometheus scrape endpoint at `/metrics` on a **dedicated internal port**,
never on their public service ports:

- **Gateway** — requests received by surface, every request it served counted once when it ended (by surface,
  status class, whose doing the end was and why), active streams, each request's time from its
  arrival to its last byte, a gateway-overhead histogram (the platform's own processing time,
  excluding the upstream provider), the upstream latency by provider (measured from the moment the
  upstream call starts, so model generation time dominates), time to the first token of a streamed
  answer, the tokens the providers counted, MCP requests timed by method and outcome, the dispatch
  gate (requests held for capacity and refused, by reason, and how long each waited), the
  inference engines it reads and the in-flight limits it learns from them, upstream breakers open
  and their transitions, the response cache (occupancy and hit/miss), the audit buffer (depth,
  size against its ceiling, records evicted at it), when the console last had nothing newer for the
  gateway, the configuration it refused and whether central settings wait for its restart, what it
  holds per user and per session, how its MCP notification streams' connections ended, how each
  built-in web search and fetch ended and the fetches' memory, and container CPU, memory and start
  time.
- **Admin API** — whether it booted degraded, responses by status class and their latency (the
  gateways' own configuration sync and audit delivery are counted but not timed: a quiet sync is
  held open for seconds by design), database-pool use against its ceiling and how long a request
  waits for a connection, the audit shares the gateways sent and what became of them, gateway replicas live and
  holding the current configuration, which replica runs each background worker and when it last
  finished, sign-in attempts by method and result, the analysis agent's backlog and model calls,
  notifications dispatched, and container CPU, memory and start time.

Every series — its type, unit, labels and what it means — is listed in the metric catalog
published with the product's documentation (`metrics.json`), beside ready-made **Kibana dashboards**
(Essential, Gateway and Control plane — see *The dashboards* below) and the
collector configuration they expect: the Elastic Agent Prometheus integration (or Metricbeat's
`prometheus` module) with typed metrics and counter rates. Import the dashboards from **Stack
Management → Saved Objects → Import**. The same dashboards for Grafana and Zabbix, Prometheus alert rules and Kibana alerting rules are
described below (*Alert rules, Grafana dashboards, Kibana alerting and Zabbix templates*).

The endpoint is **unauthenticated by design** and carries no tenant or conversation data — only
aggregate operational counters. Each deployment shape confines it:

- **VM appliance and Docker**: the built-in front end serves each endpoint as a route of its own —
  `metrics-gateway` and `metrics-api`, on their own hostnames in a TLS mode
  (`https://<metrics-gateway-host>/metrics`) — and answers only the source addresses listed in
  `METRICS_ALLOW` (IP addresses and CIDRs, separated by commas or spaces). Every other source gets
  `403`, and **while it is empty, everyone does**. Set it at install or later:
  `--set METRICS_ALLOW=10.0.0.5,192.168.10.0/24`. The source is the address the front end sees: a
  Prometheus on another host keeps its own, while a request from the Docker host itself may arrive
  from the Docker bridge's gateway address.
- **Kubernetes**: enabled by default on port 9464 (`metrics.port`; set `0` to disable). The port
  stays cluster-internal (ClusterIP); with the chart's NetworkPolicy enabled it is unreachable
  until you allowlist your monitoring namespace via `metrics.scrapeNamespaceSelector`
  (e.g. `{kubernetes.io/metadata.name: monitoring}`). If you run the Prometheus Operator, set
  `metrics.serviceMonitor.enabled: true` to get scrape configuration for both services
  automatically.

All counters and histograms are cumulative since process start (standard Prometheus semantics) —
use `rate()` / `increase()` / `histogram_quantile()` over them. Useful starting points:
`streamscope_proxy_request_outcomes_total` (below),
`streamscope_proxy_request_duration_seconds{surface}` (what clients wait, from arrival to the last
byte), `streamscope_proxy_overhead_seconds` (is the platform adding latency?),
`streamscope_proxy_upstream_duration_seconds{provider}` (how slow are providers?), and
`streamscope_proxy_content_shipped_bytes_total` with `…_bodies_shipped_total` (the conversation
content a gateway sends the console, every resend included — a gateway names what the console
already stored from it rather than sending it again, so in a steady state these grow with what
sessions add rather than with their length).

**How requests end.** `streamscope_proxy_request_outcomes_total` counts each request a gateway
served once, when it ended — a streamed answer at its last byte — on every surface (`surface`:
`llm` for the model protocols, `media` for embeddings, audio, images, video and the pass-through
routes, `mcp` for the MCP gateway, the built-in Web server included, `a2a` for the A2A gateway).
`class` is the HTTP status class the client got (`other` when it left before any status). `origin`
says whose doing the end was: `none` (served), `gateway` (the gateway refused or failed it),
`upstream` (the provider or server answered an error, timed out or could not be reached) or
`client` (a malformed request, or a client that went away). `reason` says why, in the words the
audit uses: `ok`; `auth`, `rate_limit`, `budget_exceeded`, `policy_block`, `no_route`,
`egress_refused`, `internal`; the dispatch gate's `shed`, `queue_timeout`, `gateway_saturated`,
`shutting_down` and `superseded`; `bad_request`, `model_not_found`, `client_cancelled`;
`upstream_error`, `upstream_timeout`, `upstream_unreachable` and `tool_error` (a tool that reported
its own failure). An MCP or A2A error answered with HTTP 200 is counted under `2xx` with its own
origin and reason. The `405` the MCP specification has a server answer when it does not let
clients close a session, or offers no notification stream for that protocol revision, is counted
under `4xx` as served (`origin="none"`, `reason="ok"`). An error an MCP server answered and the gateway passed on is the server's —
`origin="upstream"`, `upstream_error` — whatever its JSON-RPC code, while the same code answered by
the gateway itself keeps its meaning (`-32602` for a tool the virtual server does not have is the
client's `bad_request`). `unclassified` is an error status no reason was recorded for — report it if
it appears. `streamscope_proxy_requests_total{surface}` counts the same requests on arrival: the
difference between the two is what a gateway has in flight. For an error rate per surface:
`sum by (surface) (rate(streamscope_proxy_request_outcomes_total{origin!="none"}[5m]))` over the
same sum without the filter; `origin="upstream"` alone is the providers' share. Each MCP request
that answered a method is also timed to its final answer in
`streamscope_proxy_mcp_operation_duration_seconds{mcp_method, error_type}` (`error_type`: `none`,
`jsonrpc_error`, `tool_error`, `upstream`, `timeout`, `refused`, `cancelled`). A notification
channel an MCP client holds open is counted when it closes but timed in neither histogram: it lasts
as long as its client listens. The upstream latency and the time to the first token leave out
answers served from the response cache and exchanges an inline gateway sent for analysis, which
this gateway did not forward.

**Dispatch wait.** `streamscope_proxy_dispatch_wait_seconds{outcome}` observes every request to a
capacity-limited endpoint once, when the dispatch gate decided: `dispatched` with the time it was
held (zero when a slot was free on arrival, so the share of the lowest bucket is the share that
never waited), `refused` with the time it was held before its refusal, whatever the reason
(`streamscope_proxy_dispatch_refused_total{reason}` says which; zero when refused on arrival, as a
class refused rather than queued is). A held request whose client left
first is not observed. A rising 95th percentile of `dispatched` is the queue in front of the models
growing: give the endpoint more capacity, or raise its in-flight limit if the engine has room.

**Configuration a gateway has not applied.** `streamscope_proxy_config_refused_bodies_total` counts
the configuration bodies a gateway refused because it could not read them — an organisation's
configuration, or the platform's, that it then does not apply (the gateway logs which and tells the
console). It should stay at zero.
`streamscope_proxy_config_restart_pending` is `1` while the central settings (**Settings →
System**) the gateway last received differ from those it started with: they take effect when it
restarts.

**MCP notification streams.** `streamscope_proxy_mcp_listener_reconnects_total{result}` counts each
connection of the notification streams a gateway holds open to MCP servers that ended: `ended`
(closed cleanly), `failed` (refused, unreachable or broken) and `egress_refused` (the server's
address is not on the platform's egress list) are retried after a pause that grows, up to 30
seconds, while connections keep failing;
`settled_unsupported` (the server offers no stream) is not retried. A steady rise of `failed` or
`egress_refused` is a server, or an egress list, to look at.

**Web tools.** `streamscope_proxy_web_operations_total{operation, result}` counts each built-in web
`search` and `fetch` once, whether a client called the Web MCP server or the gateway ran it for a
model's web tool: `result` is `ok` or the category its audit record carries — `bot_challenge` (a bot
wall answered in place of the page), `url_filter_denied` and `ssrf_refused` (an address that is not
allowed), `oversized` and `fetch_memory_exceeded` (a page too large), `fetch_memory_busy` (the
fetches in flight held the whole fetch memory), `upstream_error`, `rate_limited`, `transport_error`,
`config_missing`, … A rising `fetch_memory_busy` asks for a larger `WEB_FETCH_MEMORY_MIB`.

**When the admin API boots degraded.** If a start-up step fails while the database is reachable (a
migration, most often), the admin API stays up but answers every request `503` with the code
`MIGRATION_FAILED`, and its liveness stays healthy so it is not restarted in a loop. Its metrics
endpoint still answers, with `streamscope_admin_degraded` at `1` beside its build and process
figures; every figure that needs the database is absent until a normal boot. Alert on it — for
example `max(streamscope_admin_degraded) > 0` for a few minutes — and read the reason from the
admin API's `/ready` answer or its log. A normal boot reports `0`.

**Database connection wait.** `streamscope_admin_db_pool_acquire_seconds{pool}` is how long the
admin API waited for a database connection, per pool (`tenant` serves organisation requests and the
gateways' audit delivery, `global` sign-in, gateway configuration sync and platform tables), and
`streamscope_admin_db_pool_acquire_timeouts_total{pool}` counts the waits that gave up (every
connection busy, or the database unreachable) — each one a failed request. A healthy pool hands a
connection over in about a millisecond; a rising 95th percentile with
`streamscope_admin_db_pool_connections` at its maximum means the admin API has more work than its
connections serve — slow queries holding them, or more load than one replica should carry (add a
replica where the deployment shape allows it).

**Sign-in attempts.** `streamscope_admin_auth_attempts_total{method, result}` counts every attempt to
authenticate, once: `method` is `console_password`, `portal_password`, `oidc` (an identity
provider's sign-in completing), `claim_exchange` (the trusted header or claim exchange),
`automation_key` (every request presenting an `ak-` key), `cli_token` or `mcp_token` (an OAuth token
request of the CLI or of an MCP client, a refresh included — a device still waiting for its user is
not counted); `result` is `ok`, `refused` (a wrong, unknown, revoked or expired credential, or a
malformed request), `rate_limited` (refused by a per-address or per-account limit before it was
checked) or `error` (the database or the identity provider did not answer). It names no user,
address or organisation. A rise of `refused` or `rate_limited` against a flat `ok` is someone
guessing; a rise of `error` is an outage sign-in depends on.

**Background workers.** `streamscope_admin_leader_held{lock}` is checked against the database at
scrape (at most every few seconds): a lock whose database session died mid-run reads `0` while the
run winds down, so two replicas do not both claim it. The analysis agent's
`streamscope_admin_agent_backlog_sessions` and `…_agent_backlog_oldest_seconds` say how far behind
it is (sessions not yet read by its slowest expert in use, in the organisations it runs now — the
agent on and inside its run window — each organisation counted up to 10,000, and the age of the
oldest; a session waits its organisation's cooldown and up to its interval by design, so no alert
reads the age: a stopped agent is StreamscopeWorkerStalled, failing judge calls
StreamscopeAgentCallsFailing; read at most every 30 seconds, absent when the read does not finish in
time — aggregate both with `max`), and `streamscope_admin_agent_calls_total{result}` counts its
calls to the judge model (`ok`, `refused`, `model_unavailable`, `failed`). A backlog age that grows
past the agent's interval, with `failed` or `model_unavailable` rising, means the agent cannot reach
its model. `streamscope_admin_notifications_dispatched_total{result}` counts the notifications
handed to their delivery channel (`delivered`, `failed`). `streamscope_admin_worker_interval_seconds{lock}`
is the wait each worker last chose before its next run, as your settings decide it (for the agent,
the organisations' configured intervals): a worker whose
`max(streamscope_admin_leader_last_release_timestamp_seconds)` is older than a few of its intervals
has stalled.

What a gateway holds per user and per session is read as gauges, so a sizing question has an
answer before memory runs out: `streamscope_proxy_session_detector_held_bytes`, `…_turns` and
`…_users` (the recent turns it keeps to recognise a conversation's next turn — bounded by the
session-tracking capacity above),
`streamscope_proxy_usage_counters{map}` (the budget and rate counters it tracks),
`streamscope_proxy_mcp_sessions`, `…_mcp_upstream_sessions`, `…_mcp_upstream_handshakes`,
`…_mcp_upstream_eras` and `…_mcp_upstream_listeners` (MCP client sessions, the upstream
connections behind them, what each upstream server speaks, and the notification streams held
open). The client sessions, the
upstream eras and the clients' log levels each hold at most `MCP_SESSION_MAX_ENTRIES` entries
(65,536 by default, a few hundred bytes each). The upstream connections the gateway opens itself,
which take 2–4 KB each, are held to 64 MB by default: a quarter of the setting, counted in 4 KB
units, and a server that answers with more than 4 KB takes the room of several. One answering with
more than 64 KB is used for its request but not kept. One organisation holds at most half of each
limit, so one that fills a map does not refuse the others. A new entry past a limit, or past its
organisation's half, is refused and counted in `streamscope_proxy_mcp_session_cap_drops_total{map}`. The
upstream sessions behind a client session (about 230 bytes each, one per upstream it reaches) have
no limit of their own: they are kept while their client session is held or in use. The
notification streams have a limit of their own, logged when reached. Past a limit the calls still
succeed — some slower; a log level a client sets may not be kept, and a refused client session's
calls reach their server without the protocol version it agreed — until an idle entry expires (`MCP_SESSION_IDLE_TTL_SECS`, 30 minutes). A rising count means the gateway
serves more MCP users within that window than the cap allows: raise it in **Settings → System**;
each gateway reads the new value when it restarts.
`streamscope_proxy_outbox_shipped_records_total` counts the audit records the console has answered
for; beside `streamscope_proxy_pending_audit_records` it shows whether the backlog is draining.

**When a gateway records audit faster than it can store it.** Each gateway writes its audit records
to a buffer on its own disk before sending them to the console. An unreachable console does not slow
this down: the buffer keeps filling (see the database outage note below). A gateway serving more
requests than its own disk writes can take in, for example hundreds of agents working without pause,
fills the few records it queues in memory in front of the buffer (`AUDIT_CHANNEL_CAPACITY`, 1,000 per
kind of record). `AUDIT_FAIL_MODE` (**Settings → System**, read by each gateway when it restarts)
decides what happens then (an unreadable value is read as `closed`):
- `closed` (the default): the gateway holds each new request until the queue has room. No request's
  record is dropped in front of the buffer, and the gateway serves at the rate its audit trail
  takes in (`streamscope_proxy_audit_held_requests_total` counts the requests held). A gateway
  whose disk stops answering stops serving.
- `open`: the gateway never waits for room: it drops the records that find the queue full. Each
  is counted in `streamscope_proxy_audit_dropped_records_total`, and an error is logged at most
  once a minute.

In both modes a model request's queued record counts in the gateway's request memory (see **Request
memory**) until it is written to the buffer, so a queue of large requests' records is answered with
429s (`StreamscopeRequestMemoryRefusals`) rather than taking the gateway past its memory limit. Under
`open` too, a buffer that stops being written keeps the queued records' share until it is written
again: until then, a model request needing more than the rest of the budget is answered 429 — every
one, when the queued records hold it all.

An event an MCP server sends on its own over a long-lived stream holds up no request, so in either
mode one that finds the queue full is dropped and counted. The buffer itself is capped in either
mode (`EDGE_OUTBOX_MAX_MB`; past it the oldest records go, see the database outage note). Set
`open` where serving without waiting matters more than a complete audit trail; a rising held count
under `closed`, or drop count under `open`, says the gateway needs more CPU or another replica.

**A gateway that cannot reach the console keeps serving** the configuration it last received. A
gateway restarted during the outage starts from the copy it saved on disk and logs that it does —
on the VM appliance and Docker, and on Kubernetes when a gateway container restarts inside its pod
(a new pod is not ready until the console answers). Each failed attempt to reach the console logs a
warning. Changes made in the console meanwhile — a revoked key, a removed provider — reach the
gateway only when the console answers again.

`streamscope_proxy_config_synced_timestamp_seconds` is the Unix time the console last had nothing
newer to send the gateway; it is `0` from a start until the first time it does. Alert
on `time() - streamscope_proxy_config_synced_timestamp_seconds > 300` (stale, or never current since
the start) with a `for:` longer than your gateways take to become ready, so a normal start does not
fire it. A configuration change the gateway cannot read is refused and logged as an error, and
does not hold the metric back.

#### Alert rules, Grafana dashboards, Kibana alerting and Zabbix templates

**The dashboards.** Kibana, Grafana and Zabbix get the same three views:

- **Essential** answers one question, *does something need action now?* Eight tiles, each with its
  limit written on it, turn red at the limit of a critical alert; amber is an early sign below it.
  A tile reads its value now, without the hold an alert waits through before it fires. The tiles:
  gateways reporting, server errors the gateway causes and requests it slows over the last hour
  (the two objectives below; red at the fast-burn alert's limit, 14.4 times the budget), audit records lost in the last 10 minutes, the fullest audit buffer, the oldest
  gateway configuration, the control plane, and database connection waits that timed out (amber
  only: its alert is a warning). Under them, requests by result (OK, client error,
  provider error, gateway error) and latency (gateway overhead p99, time to first token p95). A
  number that is only a count is not on it. On Zabbix it is the first page of each template's
  dashboard, for one replica: the gateway's six tiles (with *Metrics arriving* for that host, amber
  when its metrics stop, in place of the fleet count), and the control plane's own state, its
  database waits and *Gateways not in sync*.
- **Gateway** groups its charts by question: *Traffic & errors* (with *Failures by kind*: access,
  limits & load, request refused, provider, other), *Latency & queueing*, *Providers*,
  *Audit & sync*, *Tools* (MCP and web) and *Resources*.
- **Control plane**: admin API traffic, database, gateway fleet, background workers and resources.

Everywhere, a colour on a tile means a status: a tile that is only a count is neutral.

Beside the catalog and the Kibana dashboards, the product's monitoring documentation publishes:

- **Prometheus rules** (`prometheus/rules.yaml`): recording rules and alerts, each alert with a
  `severity` (`critical` pages, `warning` opens a ticket) and a `runbook_url` pointing at its
  section below. Load the file with `rule_files:` in `prometheus.yml`. Its unit tests
  (`prometheus/tests.yaml`) show each alert firing and staying silent; run them with the
  Prometheus image's own tool: `docker run --rm -v "$PWD":/w -w /w --entrypoint promtool
  prom/prometheus:v3.16.0 test rules tests.yaml`.
- **Grafana dashboards** (`grafana/`): the same Essential, Gateway and Control plane dashboards for a
  Prometheus data source. Import each JSON file (**Dashboards → New → Import**); each has a data
  source, and the Gateway and Control plane dashboards a **Service** (`job`) and a **Replica**
  (`instance`) control; Essential covers every service and replica. Two Essential tiles (server
  errors, requests slowed) read the recording rules below, so load them too. Grafana 10.4 or later.
- **Kibana alerting rules** (`kibana/alert-rules.json`) for critical conditions — audit records
  lost, a degraded admin API, stale gateway configuration, the gateway's own server errors — as
  Elasticsearch query rules in ES|QL. Saved Objects import would bring a rule in disabled;
  `kibana/install-rules.py` creates them enabled through Kibana's alerting API and updates them on
  a later run (`KIBANA_API_KEY=… python3 install-rules.py --kibana https://<kibana>`), keeping the actions
  you add to them in Kibana.
- **Zabbix templates** (`zabbix/streamscope-templates.yaml`): a template per service, linked to one
  host per replica, with the same Essential page and grouped detail pages as a template dashboard and
  triggers for the Streamscope alerts above (each tagged with the alert's name and linking its
  section below; for PostgreSQL, use Zabbix's own PostgreSQL templates).
  Import the file in **Data collection → Templates → Import**, then set each host's
  `{$STREAMSCOPE.METRICS.URL}` to its replica's metrics address, and put the admin API hosts of one
  deployment in their own host group (`{$STREAMSCOPE.FLEET.GROUP}`, by default `Streamscope AI`).
  Zabbix 7.0 or later; `zabbix/README.md` has the details. On Kubernetes, prefer the Grafana
  dashboards and Prometheus rules: a host per replica does not follow pods.

On **Kubernetes** the chart renders the rules as a `PrometheusRule`
(`metrics.prometheusRule.enabled`, with the labels your Prometheus selects rules by in
`metrics.prometheusRule.labels`) and the dashboards as ConfigMaps for Grafana's dashboard sidecar
(`metrics.grafanaDashboards.enabled`; `labels` defaults to `grafana_dashboard: "1"`).

**Service-level objectives.** Two objectives are watched with multi-window, multi-burn-rate alerts:
an alert fires when the error budget is being spent at 14.4 times the sustainable rate over the last
hour and five minutes (`…BurnFast`, critical), 6 times over six hours and thirty minutes
(`…BurnMedium`, critical), or at the sustainable rate over three days and six hours (`…BurnSlow`,
warning). The short window lets an alert end soon after the problem does.

- **Availability**: at most 0.1 % of the requests a gateway ends may be its own server errors —
  `request_outcomes_total` with `origin="gateway"` and `class="5xx"`. A refusal the gateway owes a
  client (a bad key, a rate limit, a budget, a policy block) and an error of the provider or the
  client spend no budget.
- **Overhead**: 99 % of requests spend at most 65.5 ms in the gateway itself
  (`overhead_seconds`, provider time excluded).

Recording rules `streamscope:gateway_availability_errors:ratio_rate<window>` and
`streamscope:gateway_overhead_slow:ratio_rate<window>` hold the error ratios per `job`; chart them
to see how much budget is left.

##### StreamscopeGatewayAvailabilityBurn

The gateways answer too many requests with their own server errors (`…BurnFast`, `…BurnMedium`,
`…BurnSlow`; the Kibana rule "gateway server errors above 1 %" watches the same share). On the
Gateway dashboard, **Why requests failed** names the reason: `internal` or `unclassified` — read the
gateway's log; `shed`, `queue_timeout`, `gateway_saturated` — capacity (see
StreamscopeDispatchRefusalsRising); `shutting_down` during a deploy is expected and short.

##### StreamscopeGatewayOverheadBurn

Requests spend more than 65.5 ms in the gateway itself. Check the gateway's CPU against its limit
and the dispatch queue; a policy that scans large requests (guardrails, transforms) adds its time
here. Add CPU or a replica.

##### StreamscopeAuditRecordsLost

Audit records were evicted at the gateway's audit buffer ceiling (`EDGE_OUTBOX_MAX_MB`) or dropped
with `AUDIT_FAIL_MODE=open`; they never reach the console. Find why the buffer could not drain
(StreamscopeAuditOutboxNotDraining) or why the queue in front of it filled (the gateway's CPU and
disk), then raise the ceiling or add a replica.

##### StreamscopeAuditOutboxNearCeiling

The audit buffer is over 80 % (warning) or 95 % (`StreamscopeAuditOutboxFull`, critical) of its
ceiling; past it the oldest records are evicted. The console is unreachable or slow to answer — see
StreamscopeAuditOutboxNotDraining.

##### StreamscopeAuditOutboxNotDraining

Records have waited in a gateway's buffer for 20 minutes while the console answered for none. Check
that the admin API is up (StreamscopeAdminDegraded, StreamscopeMetricsAbsent) and reachable from the
gateway — the gateway logs each failed attempt — and that the console is not refusing every share
(StreamscopeEdgeIngestRejected).

##### StreamscopeConfigSyncStale

A gateway has not held everything the console has for it for over 5 minutes, or not since it
started: revoked keys and removed providers may still be served. Check that the admin API is up and
reachable from the gateway; a configuration change the gateway cannot read is logged as an error.

##### StreamscopeConfigRefused

A gateway refused configuration the console sent because it could not read it; what it carries is
not applied on that gateway. The gateway logs the refusal; a gateway older than the admin API
(during a rolling upgrade) is the usual cause, and finishing the upgrade ends it.

##### StreamscopeConfigRestartPending

Central settings changed in **Settings → System** since a gateway started; they take effect only
when it restarts. Restart the gateway (`ssai-stow restart proxy` on the VM and Docker, a rollout on
Kubernetes) when convenient.

##### StreamscopeUpstreamBreakersOpen

A gateway has taken upstream targets out of rotation after repeated failures. The console's server
pages and notifications name them; check the provider's status or the inference server.

##### StreamscopeDispatchRefusalsRising

More than 5 % of model requests are refused for capacity: every endpoint that could serve them is
busy. Add capacity behind the busy servers, raise their in-flight limits if the engines have room,
or lower the load.

##### StreamscopeDispatchWaitHigh

The slowest 5 % of the requests the dispatch gate sent upstream waited more than 30 seconds for a
free slot, for 15 minutes. Requests are being held, not refused yet (see
StreamscopeDispatchRefusalsRising): add capacity behind the busy servers, raise their in-flight
limits if the engines have room, or lower the load. The Gateway dashboard's **Time at the gate**
shows the wait.

##### StreamscopeEngineQuiet

A gateway reads no fresh load from an inference engine it is configured to read, so the engine's
waiting-queue bound is not applied. Check that the engine's metrics endpoint answers from the
gateway.

##### StreamscopeMcpSessionCapDrops

An MCP session map is full (`MCP_SESSION_MAX_ENTRIES`, see above): calls still succeed, some slower.
Raise the limit in **Settings → System**; each gateway reads it when it restarts.

##### StreamscopeRequestMemoryRefusals

Requests are refused because the requests in flight, and the audit records of answered requests
still waiting to be written to the gateway's audit buffer, hold the whole request memory budget
(`busy`, answered 429 with `Retry-After`, which clients retry) or because a body alone needs more
than the budget (`exceeded`, answered 413). See **Request memory** above: raise the gateway's memory
limit or run more replicas; refusals that come with held requests
(`streamscope_proxy_audit_held_requests_total` rising, under `closed`) mean the gateway's disk
writes its audit buffer too slowly for the load; lower `MAX_BODY_SIZE_BYTES` if the large bodies are
not wanted.

##### StreamscopeWebFetchMemoryRefusals

Built-in web fetches are refused because the fetch memory budget (`WEB_FETCH_MEMORY_MIB`) is busy
(`busy`) or smaller than a page (`exceeded`). Raise the budget, within the gateway's memory limit.

##### StreamscopeVendorChannelUnmatched

A client signed in to its own vendor (Codex with a ChatGPT sign-in) sent the gateway's vendor side
channel a call the gateway does not list. The gateway refused it with 403, so nothing reached the
vendor, but the client may be missing something it expected: usually a new client release that
calls its vendor for something new. The gateway's log names the path (`vendor channel: a call no
rule lists was refused`, the key redacted) and the tenant. Nothing needs changing on the install;
report the path and the client's version to the Streamscope AI project, which decides
whether a future release relays, answers or keeps refusing it.

##### StreamscopeMemoryNearLimit

A gateway (`StreamscopeGatewayMemoryNearLimit`) or admin API (`StreamscopeAdminMemoryNearLimit`)
uses over 90 % of its container's memory limit; past it the container is killed. Raise the limit,
or add a replica; the gateway's per-user and per-session gauges above say what it holds.

##### StreamscopeProcessRestarting

A gateway or admin API process started again at least twice in an hour. Read its log and, on
Kubernetes, the pod's last state (`OOMKilled`, a failed liveness probe).

##### StreamscopeMetricsAbsent

Prometheus has scraped no gateway (`StreamscopeGatewayMetricsAbsent`) or no admin API
(`StreamscopeAdminMetricsAbsent`) for 10 minutes: every replica is down, or the scrape is not
configured or is refused (`METRICS_ALLOW` on the VM and Docker, `metrics.scrapeNamespaceSelector`
on Kubernetes). The Zabbix trigger reads one replica: Zabbix has read nothing from that host's
metrics address for 10 minutes, because the replica is down, the address is wrong, or the address
refuses the Zabbix server or proxy (`METRICS_ALLOW`).

##### StreamscopeAdminDegraded

An admin API replica booted degraded and answers every request `503` (see *When the admin API boots
degraded* above). Read the reason from its `/ready` answer or its log.

##### StreamscopeAdminServerErrors

More than 5 % of the admin API's answers are server errors. Read its log; check the database
(StreamscopeDbPoolAcquireTimeouts).

##### StreamscopeSignInFailuresHigh

More than one sign-in attempt a second has been refused or rate-limited for 10 minutes. The Control
plane dashboard's **Sign-in attempts refused, by method** says which way in; the security audit
(console) names the accounts. A client retrying a revoked key or token looks the same: find and fix
it.

##### StreamscopeSignInErrors

Sign-in attempts failed because they could not be checked: the database (see
StreamscopeDbPoolAcquireTimeouts) or, for `oidc`, the identity provider did not answer.

##### StreamscopeDbPoolAcquireTimeouts

Admin API requests gave up waiting for a database connection, or (`StreamscopeDbPoolExhausted`)
every connection of the pool has been in use for 10 minutes. See *Database connection wait* above:
slow queries holding connections, an unreachable database, or more load than the replicas carry.

##### StreamscopeEdgeIngestRejected

The console refused audit shares from the gateways; its notifications name what was refused and why.

##### StreamscopeGatewaysNotSynced

Fewer gateway replicas hold the current configuration than are live, for 10 minutes. The
**Platform → Edge Nodes** page of the console (SYSTEM tenant) names the replicas behind.

##### StreamscopeWorkerStalled

No admin API replica has finished a run of a background worker for three times the wait its loop
chose (`streamscope_admin_worker_interval_seconds`: the worker's setting — retention
`RETENTION_CYCLE_INTERVAL_SECS`, the usage janitor `USAGE_JANITOR_INTERVAL_SECS`, the alert
dispatcher `ALERT_DISPATCH_INTERVAL_SECS` — or, for the analysis agent, the organisations' own
intervals). A worker with no cadence (the start-up seed sync, and the upgrade check off the VM)
never fires it, and a process younger than three of a worker's waits does not either. The lock it
names is on the Control plane dashboard's **Background workers**, beside each worker's wait; read
the admin API's log for that worker. A worker still running a long pass (a retention purge of a
large backlog) holds its lock until it ends.

##### StreamscopeAgentCallsFailing

Most of the analysis agent's calls to its judge model failed in the last hour, or found the model
not served. Check the judge model each expert profile names, and that the gateway routes it.

##### StreamscopeNotificationsFailing

Notifications could not be delivered to their channel (email, a webhook, …). Check the channel's
settings and that its endpoint answers.

#### PostgreSQL metrics

The admin API's own figures are the database signal on every shape: its connection pool against
its ceiling, how long a request waits for a connection and the waits that timed out, and a degraded
boot. The database's own metrics depend on the shape:

- **VM appliance and Docker**: the database is internal to the install and exposes no metrics.
- **Kubernetes, `cnpg`**: every CloudNativePG instance runs a metrics exporter. Set
  `postgres.cnpg.monitoring.enablePodMonitor: true` (and `podMonitorLabels`, the labels your
  Prometheus selects by) for a `PodMonitor` that scrapes it.
- **Kubernetes, `external`** (a managed database): use your provider's monitoring, or run the
  Prometheus community `postgres_exporter` against the database as a role of its own:

  ```sql
  CREATE ROLE streamscope_monitor LOGIN PASSWORD '<strong-password>';
  GRANT pg_monitor TO streamscope_monitor;
  ```

  and point the exporter at it (`DATA_SOURCE_URI=<host>:5432/streamscope`,
  `DATA_SOURCE_USER=streamscope_monitor`, `DATA_SOURCE_PASS_FILE` holding the password), scraped
  beside the services.

##### PostgreSQL alerts

`rules.yaml` holds two groups for these exporters, silent without them:
`streamscope-postgres-cloudnativepg` (`cnpg_*` metrics: an instance down, connections over 80 % of
`max_connections`, a replica more than 30 s behind, WAL archiving failing, transaction ID age past
one billion) and `streamscope-postgres-exporter` (`pg_*` metrics: the database unreachable,
connections over 80 % of `max_connections`, deadlocks). A replica behind or archiving failing puts
recovery at risk: see the CloudNativePG documentation for the cluster's state; connections near
the limit with the admin API's pool at its ceiling mean more replicas than the database allows.

---

## F. Kubernetes deployment

The Kubernetes form factor runs the **same container images** as the VM appliance through a **Helm
chart**, installed and operated by `ssai-stow k8s`. It is the right choice when you already
operate Kubernetes and want horizontal scale: the gateway and control plane scale out in pods, the
database is a **managed Postgres outside the cluster** (or a CloudNativePG cluster), and TLS is
terminated by your Ingress controller with cert-manager. Backups, high availability, and storage are
owned by the database platform — not the chart.

Everything you configure later in the Admin Guide (tenants, providers, workspaces, policy) is
identical to the VM appliance; only the install and lifecycle differ.

### What you need

- A **Kubernetes cluster** (1.27+) and `kubectl` + `helm` (3.14+) configured against it — the
  installer drives your own `helm` and `kubectl`, on the current context (`--kube-context` for
  another).
- **Docker** on the machine you install from, to fetch the installer (§ A).
- A **managed Postgres** reachable from the cluster (Amazon RDS, Google Cloud SQL, AlloyDB, or any
  PostgreSQL 18+). In-cluster Postgres is supported too — **CloudNativePG** for high availability, or a
  single-pod database for evaluation only. Expert analysis reads only what was written before the
  oldest transaction still open **anywhere on that PostgreSQL server**, so a transaction another
  application leaves open (an `idle in transaction` session) pauses expert analysis until it ends.
  On a server you share, set `idle_in_transaction_session_timeout` for the other applications' roles.
- An **Ingress controller** (e.g. ingress-nginx) and **cert-manager** with a configured issuer
  (e.g. a Let's Encrypt `ClusterIssuer`).
- **DNS** records for your two public hostnames — the admin console and the gateway.

The installer pulls the chart and names every image by digest. The release's packages are public,
so the cluster needs no pull Secret, unless you install from a mirror that asks for a sign-in.

### Step 1 — Prepare the database

There are **three database modes**; pick one with `postgres.mode`, then do that mode's one-time
prep below:

| Mode | Use it for | Backups / HA | Prep before install |
|---|---|---|---|
| `external` *(default, recommended)* | a **managed Postgres outside the cluster** (RDS, Cloud SQL, AlloyDB, or any PostgreSQL 18+) | owned by the managed provider | create the database and the roles (below) |
| `cnpg` | **in-cluster high availability** via the CloudNativePG operator (a multi-instance Postgres cluster) | owned by CloudNativePG | install the CloudNativePG operator (below) |
| `embedded` | **evaluation only** — a single Postgres pod, no high availability | none — do not run production data on it | nothing — the chart provisions it |

Streamscope uses **two login roles** and three non-login roles, the same contract on every
deployment:

| Role | When | Privilege |
|---|---|---|
| migration role | startup only — runs schema migrations | owns the schema, installs the `pg_trgm` and `btree_gin` extensions (a **non-superuser** is sufficient on managed Postgres) |
| `streamscope_app` | runtime | least-privilege, row-level-security enforced — **no superuser, ever** |
| `streamscope_global`, `streamscope_ingest` | runtime, one transaction at a time | granted to `streamscope_app` so it can switch to them, **never inherited** |
| `streamscope_lookup` | never logs in | granted to the **migration role only** — never to `streamscope_app` |

**Connect directly, or through a session-mode pooler only.** Streamscope keeps per-connection state
— which tenant a connection serves, which role it runs as — for as long as it holds the connection. A
pooler in **transaction** mode (PgBouncer `pool_mode = transaction`, RDS Proxy connection
multiplexing, a managed database's built-in transaction pooler) hands one database connection to
several clients between their transactions, so that state would apply to another client's queries:
one tenant could read another's data. Point `DATABASE_URL` at the database itself or at a pooler in
**session** mode (PgBouncer `pool_mode = session`); RDS Proxy is fine only while it pins every
connection, which you cannot rely on, so prefer the database endpoint.

Streamscope refuses to start if `streamscope_app` holds the privileges of any of the three non-login
roles implicitly (a plain `GRANT`, which inherits by default, or a grant through another role), or if
one is missing — the grants must be exactly as below.

**`external` — managed Postgres.** A DBA does a one-time setup on the Postgres instance. The **migration
role** (`<migration_role>` below) is the login role your automation connects as to run migrations —
it can be the managed instance's existing owner/master user (e.g. the RDS master user, a Cloud SQL
user) or a dedicated login you create; it needs the grants below but **no superuser**. Run once:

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

Streamscope requires **PostgreSQL 18 or later** and stops at start on an older server, or on a
database whose locale is not the one above — every deploy shape creates its database with it, so
search and case-insensitive matching treat accented and non-Latin letters the same everywhere. The
first migration checks every role and grant above and stops with an error naming what is missing.

With the runtime role pre-created this way, the chart leaves it untouched (it never resets a
password it does not own). Nothing needs `SUPERUSER` at migrate or run time. The installer asks for
the two connection strings at install (Step 3):

- `MIGRATION_DATABASE_URL` = `postgres://<migration_role>:<pw>@<db-host>:5432/streamscope`
- `DATABASE_URL` = `postgres://streamscope_app:<pw>@<db-host>:5432/streamscope`

> **Connections.** Each control-plane replica opens up to 32 database connections (30 pooled, one
> held for notifications, one while it migrates at start), and the gateways open none. Size the
> instance's `max_connections` for 32 per control-plane replica — counting both the old and the new
> replica during a rolling update — plus your own tooling.

> **TLS.** Most managed providers require an encrypted connection; say so with `sslmode` on **both**
> URLs. Without it the connection is encrypted when the server offers TLS, unverified (`prefer`);
> unlike `psql`, there is no retry without TLS, so a server that offers TLS but fails the handshake,
> or whose `pg_hba.conf` admits the role only as `hostnossl`, stops the control API from starting —
> `sslmode=disable` connects without TLS.
> - `DATABASE_URL`: `?sslmode=verify-full` (encrypted, the server's certificate and name verified —
>   recommended). It trusts the public certificate authorities of Mozilla's list; for a provider
>   that signs with its own CA (Amazon RDS, Cloud SQL), add that CA as `&sslrootcert=` followed by
>   its PEM certificate itself, every character but letters and digits percent-encoded — a `+`
>   left as it is reads as a space and the certificate no longer parses
>   (`python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(open(sys.argv[1]).read(), safe=""))' ca.pem`):
>   the container has no file to point at. That CA is trusted in addition to Mozilla's list, not
>   instead of it.
> - `MIGRATION_DATABASE_URL`: `?sslmode=require` (encrypted, unverified). The installer's schema
>   check also connects with it, through `psql`, which reads `sslrootcert` only as a file path and
>   finds no CA file in its pod, so `verify-full` there fails that check.

**`cnpg` — in-cluster HA.** Install the [CloudNativePG](https://cloudnative-pg.io) operator, 1.27.1
or later (the first to run PostgreSQL 18), into the cluster first (one-time, e.g. `kubectl apply -f` its release manifest). That is the
only prep: CloudNativePG provisions the database — on the release's PostgreSQL, with the locale above
— the migration role and the `streamscope_app` runtime role (with the passwords the installer
generates for the release), and the three non-login roles with the grants above — so you **do not**
pre-create roles or give any connection strings, and the cluster runs with **no superuser account at
all**. To back the database up (*Backups, HA, and scaling*), also install CloudNativePG's [Barman
Cloud Plugin](https://cloudnative-pg.io/plugin-barman-cloud/) beside the operator (it needs
cert-manager).

**`embedded` — evaluation.** No prep. The chart runs a single Postgres pod with passwords the
installer generates. Single-pod, no HA — never put production data on it.

### Step 2 — Write your values

Your values file holds what is yours to decide — hostnames, TLS issuer, database mode, scaling. Start from this:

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

The secrets are not in it: the installer generates them, and asks for the inputs, into a Secret of
the release's own (Step 3).

Web search and the prompt-injection classifier are extensions, connected in the console (§ E,
*Extensions*).

With cert-manager, each hostname's certificate has an **RSA-3072** key (CNSA 1.0), which every TLS
client accepts; a release that changes the key re-issues the certificates once, with no step of
yours. An issuer whose policy allows only RSA-2048 (some Vault PKI roles, private CAs) refuses the
new request: the current certificate keeps serving until it expires, so widen the issuer's policy
to RSA-3072 before then (`kubectl describe certificaterequest` names the refusal). What the controller offers — TLS versions, cipher suites, key exchanges — is the
controller's setting, not the chart's. For CNSA 1.0, offer TLS 1.2 and 1.3 with the ECDHE-AES-GCM
suites and the key exchanges `X25519MLKEM768` (post-quantum), `secp384r1` and the controller's
defaults for older clients (ingress-nginx: `ssl-protocols`, `ssl-ciphers` and `ssl-ecdh-curve` in
its ConfigMap); removing X25519 or P-256 refuses the clients that offer nothing else.

The Ingress sends `Strict-Transport-Security` whenever it terminates TLS, since that is the layer
that knows whether the certificate is publicly trusted. If you front the cluster with a **private
CA**, turn it off — `ingress.hsts.enabled: false`. An HSTS pin makes a certificate warning
impossible to click through, so a browser that does not already trust your CA would be locked out of
the console, and the pin outlives the deployment that set it. The annotation is written for
**ingress-nginx**; on another controller set your own equivalent through `ingress.annotations` and
disable this one.

The Ingress also raises ingress-nginx's proxy read and send timeouts to 15 minutes
(`ingress.proxyTimeoutSeconds`, default `900`). A request the gateway holds for upstream capacity
sends nothing until it is served — up to `QOS_QUEUE_TTL_MAX_MS`, 9 minutes by default — and the
controller's own 60-second default would end it with a 504 first. Keep the value above that maximum
plus your longest answer; an annotation of the same name under `ingress.annotations` wins, and on
another controller set its equivalent there. The chart has one Ingress for all three hostnames, so the
console and API hosts get the same timeouts — harmless, since they answer quickly.

### Step 3 — Install with `ssai-stow`

```bash
sh streamscopeai.sh k8s install --values values.yaml [--namespace streamscopeai] [--release streamscopeai]
```

It asks the install answers (§ E) on a terminal — the platform administrator, the organisation, its
administrator, and, with `external`, the two database URLs — never echoing a secret one. Without a terminal, give them with `--answers FILE`
(a YAML map, `KEY: value`; keep it `0600`) or `--set KEY=VALUE`, and `--no-input`.

Then it:

- creates the namespace if needed, and applies the release's Secret, **`<release>-stowage`**:
  the generated secrets (§ E) and your answers. An existing one is reused — its values are never
  generated or asked again;
- runs `helm upgrade --install` of the release's chart, with its images pinned by digest, then your
  `--values`, waiting (`--timeout`, default 10m) until every component is ready — a release that
  does not become ready is rolled back;
- once the release is ready, runs **provisioning** as the Job `<release>-stowage`: it creates the
  platform administrator, the organisation and its administrator, generating each account's
  password, an operator key and an organisation key. These are
  recorded in the Secret **`<release>-stowage-provision`** — never in a pod log — and handed back to
  every later run, so it is idempotent. The installer prints the names of what it recorded, never
  the values; read one with
  `kubectl -n <ns> get secret <release>-stowage-provision -o jsonpath='{.data.SETUP_ADMIN_PASSWORD}' | base64 -d`.
  The Job runs again after every `k8s upgrade` and `k8s reset-db`, and is deleted once it ends, its
  log copied to the installer's output. If it fails, the release keeps running and the error names
  the fix; `ssai-stow k8s provision` runs it again (`--set KEY=VALUE` corrects a value it
  recorded or gives one it did not record; `--set KEY=` drops one, generated anew only for an
  account the run creates). `--no-provision` installs without it.

The account you install with needs, besides what helm needs for the chart, the grants that Job uses:
create, get, list, watch and delete `jobs`; get, list and watch `pods` and get `pods/log`; create
and patch `serviceaccounts`, `roles` and `rolebindings`; get, create and patch `secrets`; get
`configmaps`. The installer checks them before it changes anything.

**Network settings for the pods** (optional). `k8s install --unsafe-sysctls` (and `k8s upgrade`)
gives the gateway, the API, the console and the embedded database the network settings of a busy
server (listen queues, latency and MTU probing); a CloudNativePG database's pods are the operator's
and get none. Each node's kubelet must allow them (`--allowed-unsafe-sysctls`), and the namespace's
Pod Security level must accept them (`privileged`): the installer refuses a namespace that does not.
`ssai-stow k8s tune` prints the settings, the kubelet setting they need, and how a node itself is
tuned. Without the flag the pods run with the cluster's defaults.

`--dry-run` checks everything, then prints the Secret values it would add (secrets redacted), the
values file and the helm command, and changes nothing. `--image-registry` and `--registry-ca` install
from a mirror (§ A).

Readiness probes hold each component out of rotation until it can actually serve, so the rollout
only reports success once the system is live. Point your DNS at the Ingress address, then browse to
`https://<console-host>/system` and sign in with the platform administrator. For ongoing **scripted
provisioning** (tenants, providers, OIDC), mint an **operator key** rather than scripting a human
login — see [§ D, Automating the admin API](#automating-the-admin-api-operator-key).

**Keep the release's secrets off the cluster** — they hold `ENCRYPTION_KEY`, without which a
restored database cannot decrypt its stored provider credentials. Export them encrypted to an age
key of yours, in the same format as the VM's and Docker's secrets export:

```bash
ssai-stow k8s secrets export --namespace <ns> --recipient age1… -o streamscope-secrets.age
```

It carries the generated secrets, the secret inputs and the provisioned administrators'
credentials, never the registry login — and from 2026.12.15 on what the install was given beyond
them (its other inputs, the front's TLS mode and `byo` certificate, key and CA, its client CA), which
an install from it takes back: export again once you run 2026.12.15 or later. A first install on a new cluster — or on any shape — takes
the decrypted file back with `--secrets FILE` (`-` for standard input): `k8s install --secrets` is
refused where the release's Secret already exists, and leaves provisioning to an explicit `k8s
provision`, run once the old install's database is restored. Installing with 2026.11.89 or later
from an export taken before it, add the top-level line `export: true` to the decrypted file first
(see *Recovery playbook (appliance)*, scenario 6).

### Step 4 — Verify the install

admin-api binds only **after** migrations apply — a fresh install shows the pod `Pending`/`NotReady`
until its startup probe (`/ready`) first succeeds, and the proxy stays not-ready until it has pulled
config from a ready admin-api. The Deployments are named `<release>-streamscopeai-<component>` —
with the default release (`streamscopeai`), `streamscopeai-streamscopeai-admin-api`:

| # | Check | Pass criteria |
|---|---|---|
| 1 | `ssai-stow k8s status` | the release, version and channel; helm reports `deployed` |
| 2 | `kubectl -n <ns> get pods -l app.kubernetes.io/instance=<release>` | all pods `Running`/`Ready`, no `CrashLoopBackOff` |
| 3 | `curl -I https://<console-host>/` | a redirect to the portal, valid cert from your issuer |
| 4 | Browser → `https://<console-host>/admin` → sign in | lands on the dashboard |

If a pod stays `Running` but never `Ready`, read its logs (next section) — a degraded boot (failed
migration) holds `/ready` at `503 MIGRATION_FAILED` so it never serves traffic.

### Day-2 — Upgrade & rollback

Upgrades and rollbacks go through the installer. As on the VM, read the changelog of every release
between yours and the target first: a **BREAKING** entry names what to do around the upgrade.

```bash
# Is a newer release out? The one `upgrade --version` would move to, with its changelog
# (read from the install's registry, signed by a key the install trusts; --json for a script).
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

An upgrade reuses every value given before (`--values` adds to them — it is also how you change a
value on the same release), adds to the Secret what the new release introduces (asked as at install),
and waits for readiness (`--timeout`, default 6m): a release whose pods don't go Ready in time is
rolled back by helm. `rollback` goes back to the latest revision that deployed before the one
running; `helm -n <ns> history <release>` lists the revisions.

The previous release reads past database changes it does not know, so a rollback also works after an
upgrade that changed the database. A database change older releases cannot run on (its release says
so in the changelog) is the exception: the older admin-api then answers `503 MIGRATION_FAILED`
naming the reason and its pods never become ready, so the rolling update keeps the current admin-api
pods serving — recover from the restore point taken before the upgrade instead.

Take a restore point before every upgrade — a snapshot of the managed database, or with `cnpg` an
on-demand backup with CloudNativePG's kubectl plugin (`kubectl cnpg backup -n <ns>
<release>-streamscopeai-postgres --method=plugin --plugin-name=barman-cloud.cloudnative-pg.io`), then
wait for its `Backup` to complete (`kubectl -n <ns> get backups`). The chart
keeps no backup of its own to fall back on.

**Rotating `AUTH_SECRET`**: `ssai-stow k8s secrets rotate AUTH_SECRET --stage`, then without a
flag, then `--finish` (see *Rotating `AUTH_SECRET`* in § B); each pass restarts the pods that read it,
one at a time, and nobody is signed out.

### Day-2 — Diagnostics & recovery

Everything is driven with `ssai-stow k8s` plus ordinary `kubectl` + `helm` — there is no
separate host daemon. The control plane splits liveness (`/health`, always 200) from readiness
(`/ready`, 200 only when the database is reachable, the gateways' configuration has been prepared,
and the boot isn't degraded), so a pod that is `Running` but not `Ready` is serving no traffic and
is safe to inspect.

```bash
ssai-stow k8s status                                                       # what the release runs, helm status
ssai-stow --version                                                        # the release this installer carries
kubectl -n <ns> get pods -l app.kubernetes.io/instance=<release>         # who is unhealthy
kubectl -n <ns> logs deploy/<release>-streamscopeai-admin-api --tail=100   # control-plane / migration logs
kubectl -n <ns> logs deploy/<release>-streamscopeai-proxy --tail=100       # gateway logs
ssai-stow k8s provision                                                    # provisioning again, its log on the terminal
helm -n <ns> history <release>                                           # revisions for rollback
```

Common scenarios, least to most severe:

1. **An upgrade broke the rollout** — helm rolls back a release whose pods don't go Ready in time.
   To go back further, `ssai-stow k8s rollback [--revision N]`.
2. **Migration failed at boot** — admin-api does **not** exit; it stays `Running` and answers
   `503 MIGRATION_FAILED` on `/ready`, leaving the database at the prior version as if the migration
   never ran. Read the reason in the admin-api logs. Recover with `k8s rollback` to the prior release
   (the database is still at the prior version) **or** fix forward with a corrected release. The
   proxy stays not-ready until admin-api is ready again, so no traffic is served degraded.
3. **Pods can't pull images** (`ImagePullBackOff`) — from `ghcr.io`, check that the nodes reach it
   (egress, proxy); from a mirror, check your `imagePullSecrets` and that the nodes trust the
   mirror's CA.
4. **Console unreachable / no cert** — check the Ingress has an address and cert-manager issued the
   certificate (`kubectl -n <ns> get ingress,certificate`); a stuck cert is usually a DNS record not
   yet pointing at the Ingress, or a misconfigured issuer.
5. **Starting over on an evaluation install** — `ssai-stow k8s reset-db [--yes]` uninstalls the
   release, deletes the `embedded` database's volume and installs it again with the same Secret and
   values; provisioning then seeds the empty database, with new passwords. With `cnpg` backups on,
   give `postgres.cnpg.backup` a new `serverName` for the new cluster (or empty its folder in the
   object store first): CloudNativePG refuses to archive into a folder that already holds another
   cluster's WAL, and the new cluster would stay in setup. A database outside the release
   (`external`) is not touched.
6. **Database lost** — always with the release's Secret as it was: its `ENCRYPTION_KEY` must be
   the one the data was written with. **The chart keeps no database backup of its own** (see
   *Backups, HA, and scaling* below).
   - `external` — restore through your provider (a snapshot or a point-in-time restore) behind the
     endpoint the two URLs name, then restart the control plane
     (`kubectl -n <ns> rollout restart deployment/<release>-streamscopeai-admin-api`).
   - `cnpg`, from its backups — the cluster is created again from the object store. Delete what is
     left of the lost one (`kubectl -n <ns> delete cluster <release>-streamscopeai-postgres`, which
     also deletes its volumes), then upgrade the release with a values file that names the store to
     restore from and a **new** folder to archive into — CloudNativePG refuses to archive into a
     folder that already holds the lost cluster's WAL (the chart refuses a restore that would
     archive into the very folder it reads; the same name in another store, or on another endpoint,
     is fine):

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

     `sh streamscopeai.sh k8s upgrade --values restore.yaml --timeout 60m` — the same release the
     backup was taken from, and a timeout long enough for the restore. The cluster is rebuilt from
     the latest base backup and replays the archived WAL, the roles take the release's passwords
     again, and the control plane reconnects on its own. Take an on-demand backup then (the new
     folder holds none until the next scheduled one), and keep `backup.serverName` from then on; the
     `recovery` values are read only when the cluster is created, so they may stay.

### Hardening

The deployment ships hardened by default and matches the appliance's container posture: every
workload runs as a non-root user with no privilege escalation, all Linux capabilities dropped, the
default seccomp profile applied, and a **read-only root filesystem** (each writes only to a small
scratch area), and none is given a Kubernetes API token. Every workload also carries **CPU and memory
requests and limits** so it schedules predictably and cannot starve its neighbours; adjust them under
each component's `resources` key. Each container is given only the secrets it reads, one key at a
time.

One control is **opt-in** because it depends on your cluster's networking: set
`networkPolicy.enabled: true` to apply a **default-deny network posture**. Public traffic then reaches
the gateway and console only through your Ingress controller (`networkPolicy.ingressNamespace`); the
control API accepts only the internal components that call it; the in-cluster evaluation database
accepts only the control API; and outbound traffic is limited to DNS, the database, and web
endpoints. If an upstream you use listens on a non-standard port, add it under
`networkPolicy.extraEgress`. With the policy enabled the Prometheus metrics port is also closed by
default — allowlist your monitoring namespace via `metrics.scrapeNamespaceSelector` (see § E
Monitoring). This requires a CNI that enforces NetworkPolicy (Calico, Cilium, or an equivalent
built-in controller); on a cluster whose CNI ignores NetworkPolicy the rules are inert, so confirm
enforcement before relying on them.

Traffic between the chart's pods — the gateway to the control API, the control API to an `embedded`
database — is not TLS: it stays inside the cluster network. A `cnpg` database offers TLS, so the
control API reaches it encrypted but unverified; an `external` one is encrypted by its `sslmode`
(Step 1). When the cluster network crosses machines you do not trust, encrypt it at the CNI (Cilium
or Calico with WireGuard, or IPsec).

### Backups, HA, and scaling

- **Backups belong to the database platform.** The chart runs no backup job of its own: on
  Kubernetes the database owns backup, failover and elastic storage. With `external`, configure them
  at your provider. With `cnpg`, give the chart CloudNativePG's backup configuration (it needs the
  Barman Cloud Plugin, Step 1) — a continuous WAL archive plus a base backup every night, in an object
  store of yours:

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

  `objectStore` takes every provider the plugin supports (S3 and compatibles, Azure Blob, Google
  Cloud Storage) and workload identity in place of a key Secret; see the plugin's documentation. The
  first base backup is taken as soon as backups are on; `kubectl -n <ns> get backups` lists them.
  Keep the secrets export (Step 3) beside the backups: a restored database is unreadable
  without its `ENCRYPTION_KEY`. Restoring: *Diagnostics & recovery*, scenario 6.
- **Standby and failover, per database mode.**
  - `external` — turn on the provider's high-availability option (RDS Multi-AZ, Cloud SQL high
    availability, AlloyDB's primary instance) and give both connection URLs the endpoint that always
    names the **current primary** — never a read replica or a reader endpoint: Streamscope writes
    through every connection it opens. Prefer an option that replicates **synchronously**.
  - `cnpg` — the cluster runs `postgres.cnpg.instances` instances (3 by default): one primary and
    streaming standbys, which CloudNativePG promotes on a failure or on a switchover you ask for.
    Streamscope connects to the cluster's read-write service, which always routes to the primary, so a
    failover needs nothing from you. The cluster replicates **asynchronously** (CloudNativePG's
    default).
  - `embedded` — no standby, no failover, no backup: evaluation only.

  With asynchronous replication, a failover loses the transactions the standby had not yet received
  — including audit records the gateways had already delivered and dropped from their buffers.
- **During a failover** (or any database outage) the control plane reports not ready, so Kubernetes
  stops routing to it; it does not restart, and it is ready again on its own once the new primary
  answers. Meanwhile the console, sign-in and the admin API are unavailable. The gateways keep
  serving the traffic of every key they already know, with the configuration they hold; budgets and
  rate limits are still enforced, against the last fleet-wide totals plus each gateway's own usage
  since. Each gateway holds its audit records until the control plane is back — up to 1 GiB per
  gateway by default (`EDGE_OUTBOX_MAX_MB`, Settings → System; past it the oldest records are
  dropped and logged) — and the *pending locally-buffered audit records* metric shows how much is
  waiting. That buffer is the gateway pod's temporary storage: a gateway pod replaced, drained or
  scaled in while the control plane is unreachable loses the audit it still holds (with the control
  plane up, a stopping pod first delivers what it can within its shutdown drain). Avoid restarting,
  draining or scaling in gateway pods until the database is back; before planned database work,
  raise `proxy.autoscaling.minReplicas` to the current count, since a gateway waiting on the
  database uses little CPU and the autoscaler may scale it in.
  A control-plane pod that *starts* while the database is unreachable exits after about 90 seconds
  and is restarted by Kubernetes until it connects.
- **Scaling.** The gateway (proxy) autoscales by default (a Horizontal Pod Autoscaler on CPU);
  the control plane (admin-api) can opt into the same. Replicas coordinate through the database and
  share request limits across the fleet, so adding pods adds throughput with no shared state to
  manage. When the control plane autoscales, set its replica upper bound so per-pod rate limits add up
  to the intended total (the chart wires this from the autoscaling `maxReplicas`).
- **Per-pod memory.** The gateway and control-plane pods request 512 MiB and are limited to 1 GiB
  each, the console to 384 MiB; for what large coding-agent turns cost while in flight, see *Users*
  in § B. The autoscaler adds replicas on CPU, not memory.
- **Per-pod CPU sizing.** Each gateway and control-plane pod sizes its internal worker pool to the
  CPU it is granted, not to the node's core count. The chart sets no CPU *limit* by default (a CPU
  limit would let the scheduler throttle the latency-sensitive gateway), so it pins a worker-thread
  count instead: `proxy.workerThreads` and `adminApi.workerThreads` (default `2`) — raise these to
  give each pod more CPU before the HPA adds replicas, or set `0` and add a `resources.limits.cpu` to
  have each pod auto-size to that limit. The pod's reported CPU and memory reflect real container
  usage (the same figures `kubectl top` shows).
- **Availability during disruptions.** Any tier that runs more than one replica automatically gets a
  **PodDisruptionBudget** (keeping at least one replica up through node drains and cluster upgrades)
  and **soft anti-affinity** that spreads its replicas across nodes, so a single node loss cannot take
  a whole tier down.

---

## G. Docker deployment

The shortest path to a running system: one command on any machine that runs Docker. It brings up the
gateway, the console and a database, generates every secret, and creates the platform
administrator and an organisation with its administrator — from there, the organisation is set up
in the console.

Use it to evaluate Streamscope, and to run it where a single host is the right size. For elastic
capacity or a managed database, use Kubernetes (section F); for an appliance with atomic A/B
upgrades and off-host backups, use the VM (sections B–D). All three run the same containers, so
anything you configure afterwards is identical.

### What you need

- A machine with **Docker** and its **Compose plugin** (`docker compose version` reports 2.20 or
  newer). The separate `docker-compose` command is a retired version and is not supported.
- About **4 GB of memory** free for the base stack, and 8 GB if you turn on the optional
  prompt-injection guardrail. The services grow with the host: at every start the database, the
  gateway and the admin API are each given a share of the host's memory (30 %, 20 % and 10 %, up
  to 16 GB, 8 GB and 4 GB), never less than the base stack's own limits. The shares are ceilings:
  the gateway and the admin API reach them only under load, while the database keeps a quarter of
  its share as its cache, filled as data is read. On Docker Desktop, whose containers run in a VM of their own, the services
  keep the base limits (512 MB for the gateway and the admin API), which hold a few large
  coding-agent turns at once — what each costs is under *Users* in § B.
- Access to the release registry (§ A). Nothing else — no source tree, no language runtimes, no
  database to prepare.

### Step 1 — Install

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh && sh streamscopeai.sh
```

It asks where to install (default `./streamscopeai`) and how to serve (default: only on this
machine, plain HTTP on a loopback address), then the install answers of § E: the platform
administrator's email — the one answer with no default — the organisation's name (`Default`) and
short name (`default`), its administrator's email (the platform administrator's), and the addresses
allowed to scrape metrics (none). It shows them for review, checks Docker, Compose and the ports,
then:

- writes the deployment into the install directory,
- generates the encryption key, the signing secret and the database passwords,
- pulls the release's images by digest, starts the stack and waits for it to be ready,
- creates a platform administrator and an organisation with its own administrator,
- and saves their credentials to `streamscopeai/credentials.txt` (readable only by you).

Typing your email and pressing Enter at every other question gives an organisation named `Default`,
whose administrator uses the platform administrator's email address. They are separate accounts,
each with its own generated password.

When it finishes it prints the console's address, by default `http://127.0.0.1:3000`: the users'
portal at `/`, the organisation's console at `/admin`, the platform's at `/system`. The gateway is
on `http://127.0.0.1:8080/v1` and the admin API on `http://127.0.0.1:9090`;
`streamscopeai/ssai-stow status` prints every route's URL.

To install without being asked anything, add `--no-input` and give at least the administrator's
email, `--set SETUP_ADMIN_EMAIL=you@example.com`; give other answers with `--set KEY=VALUE`
or `--answers answers.yaml` (a YAML map, `KEY: value`, with an optional `tls` section — `mode`, `cert`,
`key`, `ca`, paths relative to the file — so one file describes the whole install), or `--given FILE|-`
(the same answers and TLS material as PEM, from a file or standard input: § D); add `--no-provision`
to create even the platform administrator yourself, in the console's setup page.

Useful options:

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

Nothing is pulled or written until every check has passed — free ports, Docker and Compose versions,
and with `--offline` every image present — and a failed first install removes the directory it
created, so running it again with the fixing option starts clean. For example, when something
already holds port 3000:

```bash
sh streamscopeai.sh --ports console=3100
```

**Without registry access**, prefer a mirror (§ A). Otherwise, load the release's images on the host
(`docker load`, keeping the release's tags — including the TLS front end's,
`ghcr.io/norvexlabs/streamscopeai-front:v<version>`) and install with `--offline`: each image is checked against
the release, and any that is missing is named. Make the archive on a host with the same kind of
Docker image store as the target.

### Step 2 — Set up the organisation in the console

Sign in at `http://127.0.0.1:3000/admin` as the organisation administrator from `credentials.txt`, then,
as the Admin Guide's *Getting started* describes:

1. add your model provider: **Gateways → LLM**, **+ Add Server** — its API key, or the address of
   a self-hosted server;
2. allow the **Default** workspace to use it: **Governance → Workspaces**, **Default**, its
   **Access** tab;
3. add yourself (or your users) to that workspace and create an **API key** for each, on the
   **Keys** page — a key is minted only for a member of the workspace.

A provider on your own network — a vLLM or Ollama server on the LAN, say — is a private address,
which the platform refuses until it is listed: sign in as the platform administrator at
`http://127.0.0.1:3000/system` and add it to the `llm` list under **Settings → Egress** first (§ E,
*Internal-egress posture*).

### Step 3 — Check it works

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer <the API key you created>" \
  -H "Content-Type: application/json" \
  -d '{"model":"<a model listed in the console>","messages":[{"role":"user","content":"hello"}]}'
```

The request appears in the console under **Audit Log** within a second or two, with its cost, its tokens
and the policy decisions that were applied to it.

### Step 4 — Connect a coding agent or the CLI

```bash
curl http://127.0.0.1:3000/api/v1/cli/install.sh | sh
ssai login http://127.0.0.1:3000/portal/t/<your organisation>
ssai provision
```

On Windows, install it from PowerShell instead (`irm http://127.0.0.1:3000/api/v1/cli/install.ps1 |
iex`); `login` and `provision` are the same.

`provision` writes the configuration for whichever client you pick, with a key of its own. Everything
the CLI needs is discovered from the console address you give it.

One limitation on the loopback setup: `ssai run --sandbox` requires the gateway to be
reachable over HTTPS, because the sandbox works by intercepting encrypted connections. Unsandboxed
`ssai run` works as normal; for the sandbox, install with TLS as below.

### Going beyond your own machine

The default install listens on a loopback address only, which is what makes it safe to serve over
plain HTTP. Serving that same setup on a network address would put sign-in credentials in the clear,
so the installer never does.

To serve real users, give it hostnames and a TLS mode (the five routes and the modes are in
*TLS modes*, § B):

```bash
sh streamscopeai.sh --tls acme --set STOWAGE_ACME_EMAIL=ops@example.com \
  --domains console=admin.example.com,api=api.example.com,gateway=gateway.example.com,metrics-api=metrics-api.example.com,metrics-gateway=metrics-gw.example.com
```

That serves every route over HTTPS on ports 80 and 443 (`--http-port` / `--https-port` move them),
and keeps the protection the loopback setup relaxes: session cookies are secure-only. Point DNS for
every name at the host first, so the certificate request can be answered. `--tls internal` gives a
self-signed setup for trying TLS out; `--tls byo --cert … --key …` takes your own certificate.

Loopback and TLS are two different installs: moving between them is a new install in another
directory. Between TLS modes, a re-run moves (below).

### Day-2 — Change settings, upgrade and roll back

The install keeps its own installer, `streamscopeai/ssai-stow`. Run it again on the directory to
change what was recorded — it changes what it is given, and only that, then brings the stack up again
and runs provisioning:

```bash
streamscopeai/ssai-stow status --dir ./streamscopeai                  # release, URLs, settings, services
streamscopeai/ssai-stow --version                                     # the release it carries
streamscopeai/ssai-stow describe                                      # what that release offers, no install needed
streamscopeai/ssai-stow --dir ./streamscopeai --set API_DOCS_PUBLIC=false
streamscopeai/ssai-stow --dir ./streamscopeai --ports gateway=8180
streamscopeai/ssai-stow --dir ./streamscopeai --tls byo --cert cert.pem --key key.pem
```

Each change is logged; the values it replaced are kept, so a re-run giving them back undoes it.
`--address`, `--registry` and `--registry-ca` are fixed at the first install. When you move a port or
a domain, update the same URL in the console under **Settings → Defaults**.

The installer also runs the stack's services one at a time — `ps`, `logs <service>`, `restart`,
`stop` and `start <service>`, `exec <service> -- <command>`. There is no command that stops the
whole stack: `uninstall` takes it down, removing its containers and networks and keeping its data
and the install directory, and running `streamscopeai/ssai-stow --dir ./streamscopeai` again brings
it back on that data, with the same accounts and keys. `uninstall --data` also
deletes the data **and the install directory** — its secrets (the encryption key included), the
snapshots and the release kept for rollback: copy off what you want to keep first.

**Network tuning.** Each container takes the host's network settings. The host itself is not
changed: the install says in one line when its settings differ from what the gateway's load
wants. `streamscopeai/ssai-stow tune` shows the difference, and `tune --apply` (as root, asked
first) writes it; `--revert` puts the host back. The release tunes for a host serving the gateway's
many connections (the `network` profile); on a host shared with other work, a re-run adding
`--tune-profile default` asks for less (`--tune-profile release` returns to the release's own).

**Upgrade** with the new release's installer, or name the version:

```bash
# Is a newer release out? The one `upgrade --version` would move to, with its changelog
# (read from the install's registry, signed by a key the install trusts; --json for a script).
streamscopeai/ssai-stow updates --dir ./streamscopeai [--channel C] [--version V]
streamscopeai/ssai-stow upgrade --dir ./streamscopeai --version <release>
# or: docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh && sh streamscopeai.sh upgrade --dir ./streamscopeai
```

`<release>` is the version you are moving to, e.g. `2026.11.1`; read the changelog of every release
between yours and it first — a **BREAKING** entry names what to do around the upgrade. An upgrade checks the release's
signature, pulls its images, and only then dumps the database to `streamscopeai/snapshots/`, keeps the
running release to roll back to, carries every setting forward (asking for anything the new release
introduces), starts the stack and runs provisioning. There is a short interruption while the services
restart: this shape runs one of each service, so there is no rolling update.

If the upgrade does not come up, the most common reason is a database change that could not be
applied. The deployment reports itself unhealthy rather than starting in a half-migrated state, and
each change is applied whole or not at all — so nothing is left half-written. Go back with the
installer the install now keeps:

```bash
streamscopeai/ssai-stow rollback --dir ./streamscopeai
```

**A rollback also works after the database changed.** The previous release reads past database
changes it does not know — including the ones a partly-failed upgrade applied before a later change
failed. The installer checks before doing anything, and refuses when the database carries a change
older releases cannot run on (its release says so in the changelog), pointing you at the snapshot it
took before the upgrade — restore that instead.

Keep the snapshots in `streamscopeai/snapshots/` for as long as you might want to go back, and copy
them off the host.

**A release that starts a new database baseline cannot be upgraded to.** Rarely, a release resets the
database's shape instead of changing it; its changelog entry is marked **BREAKING** and says so.
The data does not carry across it: the new release's `reset-db --new-baseline` wipes it and installs
that release with the install's settings, keeping the host, its keys, certificates and generated
secrets, and provisions it afresh — set the organisation up again in the console. On Docker run the
new release's installer, `streamscopeai/ssai-stow reset-db --new-baseline --dir ./streamscopeai`;
on the VM `sudo ssai-stow reset-db --new-baseline [--version V]` (it writes the new release's
system, and the boot into it does the crossing); on Kubernetes `k8s reset-db --new-baseline`, run by
the new release's installer. With an `external` database the installer does not touch that
database, so take the old release down first (`k8s uninstall`), drop the database and create it
again with § F Step 1's `CREATE DATABASE` — on the PostgreSQL release the new release requires —
and run Step 1's two statements on it again (`ALTER SCHEMA public OWNER TO …`, `GRANT CREATE ON
DATABASE …`; the roles belong to the server and are kept). On a new server, run all of Step 1. Then
install the new release with its installer. The installer refuses an `upgrade` to such a release,
and a `rollback` from it to a release of the previous baseline, before anything changes — on the VM
before it writes the new system — naming `reset-db --new-baseline` as the way across.

`streamscopeai/ssai-stow reset-db --dir ./streamscopeai` takes the install back to its first setup:
it deletes the database and the gateway's buffers (the certificates are kept), starts again and
provisions anew, with new passwords. Nothing is dumped first.

Rotate the signing secret with `streamscopeai/ssai-stow secrets rotate AUTH_SECRET --dir ./streamscopeai`
and its `--stage` / `--finish` passes (see *Rotating `AUTH_SECRET`*, § B); replace the internal
service secret in one pass with `streamscopeai/ssai-stow secrets rotate INTERNAL_SERVICE_SECRET --dir
./streamscopeai` (see *Replacing `INTERNAL_SERVICE_SECRET`*, § B).

### Hardening

- **Keep it on loopback, or put it behind TLS.** There is no third option that is safe.
- **Move the credentials off the host.** `credentials.txt` holds the two accounts' passwords and
  their automation keys (the platform's operator key and the organisation's). Record them wherever you keep secrets and delete the file.
- **Export the secrets.** The encryption key cannot be rotated once provider credentials have been
  stored; it is generated for you and kept in the install directory. Keep an encrypted copy off the
  host: `streamscopeai/ssai-stow secrets export --dir ./streamscopeai --recipient age1…`.
- **Egress is closed by default.** The platform reaches no private network address until the
  platform administrator lists it under **Settings → Egress**, and cloud metadata endpoints are
  refused in every case. List only what you trust (see § E, *Internal-egress posture*).
- **The database port is not published.** Reach it through the deployment when you need to.

### Backups

This shape runs one database on one host, with no standby and no failover: its answer to a lost
database or a lost host is these backups. The same off-host backups as the VM appliance (§ D,
*Backup & restore*), run by the install's own installer:

```bash
sudo streamscopeai/ssai-stow backup config --dir ./streamscopeai \
  --destination remote:streamscope --rclone-config rclone.conf --recipient age1… \
  [--schedule daily] [--retention-days 30] [--profile full|config]
sudo streamscopeai/ssai-stow backup verify --dir ./streamscopeai   # writes a probe file to the destination
sudo streamscopeai/ssai-stow backup run --dir ./streamscopeai      # back up now
streamscopeai/ssai-stow backup status|list --dir ./streamscopeai
sudo streamscopeai/ssai-stow restore <backup> --dir ./streamscopeai --identity key.txt
```

Each backup is the database, encrypted to the age public keys given (the private keys stay with
you) as it streams to the rclone destination. The schedule is a systemd timer of the install's own,
set up when the installer runs as root on a host with systemd; elsewhere a backup runs when you run
`backup run`. A restore loads the backup into a database of its own and swaps it in only once the
load succeeded, then brings the stack up and runs provisioning. Every upgrade also dumps the
database to `streamscopeai/snapshots/` first. Backups can also stay on the host and be pulled over
SSH (`sudo streamscopeai/ssai-stow backup config --dir ./streamscopeai --keep-local N --recipient
age1…`, then `backup export`, `backup run --output` and `restore --input`, each with `--dir`), as
on the VM (§ D, *Backups kept on the appliance*) — except that an upgrade here dumps to
`snapshots/` rather than adding a kept backup, and the disk-pressure watch reads the filesystem
holding Docker's data, which may not be the one holding the install directory.

Keep the secrets export beside the backups — from 2026.12.15 on it also carries the install's other
inputs and its front's TLS mode and `byo` material, so take a new one after upgrading: to rebuild on
a new host, install with the decrypted
export (`env STOWAGE_PINNED=1 sh streamscopeai.sh --secrets secrets.yaml`, with the installer of
the backup's release: `streamscopeai-installer:v<version>`, or `v<version>-r<N>` for a later
revision; with 2026.11.89 or later
and an export taken before it, add the top-level line `export: true` first, see § D, *Recovery
playbook (appliance)*, scenario 6) — it starts without
provisioning and takes no backup, waiting for your data (`status` says so) — then `restore
--unrecorded` the backup into it (the new install
took none of the lost one's backups, so it holds no record to check them against; see § D, *Backup &
restore*). In the `acme` and `dns-cloudflare` modes the backups hold the front's certificates too,
and the new install's front waits for the restore to put them back, as on the VM (§ D, *Recovery
playbook (appliance)*, scenario 6). With `--tls internal`, the new
install keeps the lost one's root, so the clients that trusted it still do. If the database must
survive the loss of a host, run a managed database or CloudNativePG on Kubernetes (§ F, *Backups,
HA, and scaling*).

**Disk space.** On the same root-and-systemd hosts the install also runs the appliance's
disk-pressure watch: every 10 minutes it reads the filesystem holding Docker's data and, past 75 %,
has the platform purge the oldest audit data first; `ssai-stow status` shows the last reading.

**Certificates.** With your own certificate (`--tls byo`), `ssai-stow status` shows its expiry date
and warns from 30 days before it; a certificate whose chain does not verify without `--ca` is
refused at install, so give the full chain (or `--ca`).

### Processor architecture

The published images are built for **x86-64**. On an Apple Silicon or other ARM machine, Docker will
run them through emulation: usable for evaluation, noticeably slower, and the optional
prompt-injection guardrail may not run at all. Use an x86-64 host for anything beyond trying it out.

---

## H. Serving your own models with vLLM

Streamscope forwards to a self-hosted vLLM like any other OpenAI-compatible server. When one engine
is not enough, run **replicas** and add each as an **endpoint** of one upstream server (Admin Guide,
*Replica endpoints*): the gateway pins each conversation to one replica, so that replica's prefix
cache keeps serving the conversation's earlier turns, and moves it to another replica only when its
replica fails.

**Replicas or tensor parallelism.** If the model fits on one GPU, run one vLLM process per GPU and
add each as an endpoint: that gives more total throughput than one process spanning the GPUs, and
the gateway sees each queue on its own. Use tensor parallelism (`--tensor-parallel-size`) when the
model does not fit on one GPU, when long agent contexts need one large KV cache, or for the lowest
per-token latency (it needs a fast GPU interconnect). Do not also enable vLLM's internal data-parallel
load balancer behind the gateway — the gateway cannot see its ranks, so it cannot keep a
conversation on one of them.

**Start every replica the same way.** The gateway treats replicas as one model, so they must answer
to the same name and serve the same weights:

- `--served-model-name <name>` on every replica. Without it the model's name is its weights path,
  which differs between hosts and makes each replica a different model.
- The same weights and the same `--max-model-len`. When replicas report different context windows,
  clients are shown the smallest; the server page flags the difference.
- Tool calling needs `--enable-auto-tool-choice --tool-call-parser <parser>`. Without it the engine
  serves no tools, but the model is assumed to support them unless you turn the capability off on
  the model.
- LoRA adapters (`--enable-lora`, `--lora-modules`) may differ between replicas: an adapter is sent
  only to the replicas that list it.

**Let the gateway reach the model list.** Each replica's `GET /v1/models` must be reachable from the
gateway with the server's credential. An endpoint whose list cannot be read is assumed to serve every
model of its server — fine for identical replicas, wrong for replicas that load different adapters.

**Price the model.** vLLM publishes no prices, so a vLLM model is *unpriced* until you set its rates
(free, or an internal chargeback rate) — and a budget cannot be enforced on an unpriced model.

**Engine metrics are read by default.** For a vLLM server, every gateway replica reads each
endpoint's `/metrics` every few seconds (`QOS_METRICS_POLL_SECS`, default 2) so the server's
dashboard can show the engine's queue, KV cache and throughput — so that path must be reachable from
the gateways. It is read at the engine's root even when the endpoint is an OpenAI-style base URL ending
in `/v1`. Turn it off per server on its **QoS** tab if the port is not reachable; the
tab's **Probe engines** shows what each endpoint answers.

**Capacity, so the gateway can queue instead of the engine.** A saturated engine queues internally,
where the gateway can no longer choose who goes first. Give the server the *Gateway-managed* mode on
its server page (**QoS**), and the gateway holds the overflow itself:

- **Requests in flight per engine** — how many the gateway may have running at one endpoint at
  once, counted by **each gateway replica**: with N replicas an engine can receive N times it, so
  divide the engine's capacity by the replicas (the tab shows how many are connected, and **Probe
  engines** suggests a value once an engine has been seen keeping requests waiting). Start from what
  the engine sustains — vLLM's `--max-num-seqs` is a cap, not a capacity — and lower it if the
  engine still builds a queue. The server's **QoS** tab lists the vLLM settings that decide when an
  engine queues.
- **Engine queue allowed** — how long that replica's own waiting queue may grow before the gateway
  stops sending it more. `0` means "send nothing while anything is waiting there". The gateway reads
  this from the replica's `/metrics`, so that endpoint must be reachable from the gateway — leave it
  unset if it is not, and the in-flight count alone will bound the replica. The read presents the
  server's own credential as a bearer token, so an engine behind a proxy that checks one is
  satisfied; a plain engine ignores it. A proxy that expects some other scheme refuses the read, and
  so does one in front of a server whose models are not routed to any alias yet — in both cases the
  gateway says so in the log instead of letting the silence pass for an engine with nothing queued. A
  reading that stops
  arriving (the engine restarted, the port went away, the path now refuses) expires after three
  polling intervals and the gateway falls back to that count, rather than holding traffic against a
  number nobody is refreshing — and names the endpoint in the log the first time it goes quiet, so a
  bound that has silently stopped applying is something you are told about rather than something you
  have to notice. Several gateway replicas
  reading the same engine share that number, which is what stops them filling it independently.
- Set both on the server for every replica, or override one replica on its own row when a machine is
  smaller or larger than its siblings.

**If something of yours sits in front of Streamscope.** A held request sends nothing to the client
until the gateway dispatches it — up to the deployment's maximum hold (`QOS_QUEUE_TTL_MAX_MS`,
9 minutes unless you change it; the Background class waits up to 2 minutes), *before* the upstream
call starts and on top of the model's own answer time. A reverse proxy, load balancer or CDN of
yours whose idle or read timeout is shorter than that turns a hold into a gateway timeout its caller
cannot tell apart from a dead upstream, and which nothing in Streamscope records. The TLS front end
shipped with the appliance and the Docker deployment sets no such timeout, and the Helm chart sets
ingress-nginx's to 15 minutes (§ F); anything you add in front is yours to raise — or lower
`QOS_QUEUE_TTL_MAX_MS` below it. A replica that is shutting down refuses every held request at once
(the client is told to retry), so a long hold never delays a restart.

**Priority, only if you started vLLM for it.** With the *Engine priority only* mode, or the
*Gateway-managed* mode with "the engines run with --scheduling-policy priority" ticked, the gateway
also tells the engine what each request it hands over is worth. That requires the engine
to run `--scheduling-policy priority`: vLLM's API documents a non-zero priority as an error on a
server that does not, and priority there only reorders what is waiting — it never interrupts a
request already running. Leave it unticked (the default) and the ordering stays entirely the
gateway's, which works on any engine.

**Admission limits.** vLLM's own `--max-num-queued-reqs` / `--max-num-queued-tokens` refuse with
HTTP 503 once its queue is full. The gateway treats that as "this replica is full", moves the
request to another replica if one can serve it, and otherwise holds it — but it is a blunt backstop:
with the capacity settings above, the gateway stops sending long before the engine has to refuse.
