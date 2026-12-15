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

With Docker, and nothing installed:

```bash
docker run --rm ghcr.io/norvexlabs/streamscopeai-installer:latest > streamscopeai.sh
sh streamscopeai.sh audit                                          # the latest release
sh streamscopeai.sh audit --version <version> --fail-on gate       # a given release; exit 1 where our release gate would refuse it
```

It verifies each SBOM's signature, then scans every image, the OS bundle and the installer against
today's vulnerability database. Each line is one finding: severity, artifact, advisory, package
(and, for a program, the file it was found in), then the version that fixes it or `no fix`. The last
lines sum it up: **fixable** findings have a fixed upstream version; **no fix** ones have no fixed
version upstream yet, most of them in the Ubuntu kernel of the VM appliance.

A Go finding whose vulnerable code the program does not link is shown `not affected: code not
linked`, from the release's signed VEX, and never counted. Every other high or critical finding
with a fix is either removed before release or accepted in [`audit-allow.yaml`](audit-allow.yaml),
which names the flaw, why it cannot be reached in the product, and the date the acceptance ends.
The release records the gate it passed, so the audit shows each accepted finding as `accepted until
<date>: <reason>`. `--fail-on gate` applies that same gate today (an expired acceptance counts
again); `--fail-on <severity>` applies your own level and counts accepted findings too. An older
release records no gate, and `--fail-on gate` refuses it (exit 3).

## Scope

In scope: the gateway, the admin API and console, the member portal, the `ssai` CLI and its
sandbox, the provisioning hook, the Helm chart and the VM appliance as published here. Third-party
AI clients, model providers and MCP servers that the gateway connects to are out of scope; report
those to their maintainers.
