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

Security fixes ship in a new stable release; earlier releases are not patched. Upgrade to the
latest stable release to receive them.

## Verifying a release

Every image, chart, installer and VM disk of a release is signed and carries a software bill of
materials (SBOM), and every install and upgrade verifies the signature before it runs anything. The
`ssai` CLI a gateway serves is part of that release. `ssai-stow audit` checks a release against
today's vulnerability advisories, and `ssai-stow sbom export` writes its SBOMs for your own tools
(see the Operator Guide, "Getting the installer"). The release's OpenTofu package is signed with the
same key (see the Operator Guide, "The release's OpenTofu package").

## Scope

In scope: the gateway, the admin API and console, the member portal, the `ssai` CLI and its
sandbox, the provisioning hook, the Helm chart and the VM appliance as published here. Third-party
AI clients, model providers and MCP servers that the gateway connects to are out of scope; report
those to their maintainers.
