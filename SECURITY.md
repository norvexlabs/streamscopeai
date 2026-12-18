# Security policy

## Reporting a vulnerability

Please do not report a vulnerability in a public issue, discussion or pull request. Report it
privately through this repository's **Security** tab → **Report a vulnerability**. Only the
maintainers see the report.

A useful report includes:

- the release you tested (`v<version>`; `ssai --version` prints the CLI's) and
  the deploy shape (VM appliance, Kubernetes or Docker);
- what an attacker needs (an account, a role, network position) and what they gain;
- steps to reproduce, or a proof of concept against your own install.

We acknowledge the report, keep you informed while we work on it, and agree a disclosure date with
you. Once a fixed release is published, we publish a security advisory here, crediting you unless
you prefer otherwise.

## Supported versions

Streamscope AI is released continuously; there is no long-term support line. Security fixes
ship in a new stable release, free of charge, and earlier releases are not patched. Upgrade to the
latest stable release to receive them: `ssai-stow` upgrades an install in place.

The project is non-commercial open source: no paid licence, support or hosted service is offered,
so no support period is promised beyond this policy.

## Verifying a release

Every image, chart, installer and VM disk of a release is signed and carries a software bill of
materials (SBOM), and every install and upgrade verifies the signature before it runs anything. The
`ssai` CLI a gateway serves is part of that release. `ssai-stow audit` checks a release against
today's vulnerability advisories, and `ssai-stow sbom export` writes its SBOMs for your own tools
(see the Operator Guide, "Getting the installer"). The release's OpenTofu package is signed with the
same key (see the Operator Guide, "The release's OpenTofu package").

## Check a release yourself

With Docker, and nothing installed, from any directory:

```bash
docker run --rm --pull always ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh --version                                      # the installer you run
sh streamscopeai.sh audit                                          # the latest release
sh streamscopeai.sh audit --version <version> --fail-on gate       # a given release; exit 1 where our release gate would refuse it
sh streamscopeai.sh audit --os                                     # the VM appliance's operating system
```

`--pull always` fetches the current installer: without it, Docker reuses an installer it kept from
an earlier run, and that one audits its own, older release (its first line names the release).
From release 2026.12.38, an outdated installer stops with exit code 1 and prints the line that
fetches the current one. `audit --version <version>` still audits an older release on purpose.
`sh streamscopeai.sh --version` prints the installer's release and the Stowage version it was
built with. The output described below needs an installer of release 2026.12.37 or later (Stowage
0.72.0): an older installer prints no table.

It verifies each SBOM's signature, scans every image and the installer against today's
vulnerability database, and starts with its answer:

- **`OK: nothing needs your attention.`**
- **`N findings need your attention.`** A finding needs it when it is high or critical, a fixed
  version exists upstream, and the release neither removed it nor explains it (below). Each
  artifact with such a finding gets a block: whose it is (one of our images, one built by our
  installer, Stowage, or the VM's operating system), what fixes it, then one line per package with
  the version that fixes it. On a release already published, this usually means an advisory came
  out after the release; the next release fixes it or explains it.

Under each block, a table lists the artifact's advisories, one row per advisory and package:

| Column | What it shows |
|---|---|
| `SEVERITY` | critical, high, medium, low, or `not rated yet` |
| `ADVISORY` | the advisory's identifier (`CVE-…`, `GHSA-…`, `GO-…`) |
| `CVE` | the CVE a `GHSA-` or `GO-` advisory stands for, else `-` |
| `PACKAGE`, `INSTALLED` | the package and the version the artifact carries |
| `FIX` | the version that fixes it, or `no fix yet` |
| `STANDING` | `attention` (needs it), `accepted until <date>`, `not affected`, or `-` |
| `DESCRIPTION` | the vulnerability database's description |

In a terminal the table is coloured and the descriptions fit the terminal's width. When the output
goes to a file or a pipe, or `NO_COLOR` is set, it is plain and the descriptions are cut at 80
characters. An artifact with nothing to act on gets one line and no table.

Every other artifact gets one line, and the rest is only counted: lower findings with a fix,
findings we accepted, findings that do not affect the program, findings no fix has been published
for yet (no one can update past those today), and findings whose maintainer declines a fix. A
finding no one has given a severity to yet reads `not rated yet`. `--all` prints every finding.

The VM appliance's operating system (its OS bundle and disks) runs only on the VM, so it is audited
on its own with `--os`. Most of its findings are in the Linux kernel and have no fix published yet.

A Go finding whose vulnerable code the program does not link is judged not affected, from the
release's signed VEX, and never needs your attention. Every other high or critical finding with a
fix is either removed before release or accepted in [`audit-allow.yaml`](audit-allow.yaml), which
names the flaw, why it cannot be reached in the product, and the date the acceptance ends. The
release records the gate it passed, and one line says whether that gate was applied and whether the
release passes it today. `--fail-on gate` exits 1 where it does not (an expired acceptance counts
again); `--fail-on <severity>` applies your own level and counts accepted findings too. An older
release records no gate, and `--fail-on gate` refuses it (exit 3).

For a scanner or dashboard of your own, `sh streamscopeai.sh sbom export <dir>` writes each
artifact's verified SBOM (SPDX) and VEX (OpenVEX), which `grype --vex` and `trivy --vex` apply;
`sbom export --help` shows how.

## Scope

In scope: the gateway, the admin API and console, the member portal, the `ssai` CLI and its
sandbox, the provisioning hook, the Helm chart and the VM appliance as published here. Third-party
AI clients, model providers and MCP servers that the gateway connects to are out of scope; report
those to their maintainers.
