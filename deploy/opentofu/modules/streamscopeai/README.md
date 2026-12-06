# Streamscope AI: the install template

A module that decides what one box's install of Streamscope AI is given: its TLS mode, its names
and its inputs. It makes no resource and configures no provider, so any root can call it: the
roots in this package call it for their own VM, and a larger deployment can call it once per box,
or behind a `count`. A root gives its outputs to its VM module's seed and install:

```hcl
module "ai" {
  source = "../modules/streamscopeai"

  setup_admin_email = "ops@example.com"
  tls               = "dns-cloudflare"
  domains = {
    console         = "admin.example.com"
    api             = "api.example.com"
    gateway         = "gateway.example.com"
    metrics-api     = "metrics-api.example.com"
    metrics-gateway = "metrics-gw.example.com"
  }
  cloudflare_api_token = var.cloudflare_api_token # ephemeral
}

# … the VM module's tls, domains, inputs and secret_inputs: module.ai.tls, .domains, .inputs,
# .secret_inputs
```

| Variable | Input | Default |
|---|---|---|
| `setup_admin_email` (required) | `SETUP_ADMIN_EMAIL` | — |
| `tenant_name`, `tenant_slug`, `tenant_admin_email` | `TENANT_NAME`, `TENANT_SLUG`, `TENANT_ADMIN_EMAIL` | the release's |
| `tls` (required) | the front's mode: `acme`, `dns-cloudflare` or `internal` | — |
| `domains` (required) | route → name, for `console`, `api`, `gateway`, `metrics-api`, `metrics-gateway` | — |
| `acme_email` | `STOWAGE_ACME_EMAIL` | none |
| `metrics_allow` | `METRICS_ALLOW` (comma-joined) | no source |
| `inputs` | any other non-secret input, e.g. `AUTH_MODE`, `API_DOCS_PUBLIC`, `RUST_LOG` | the release's |
| `cloudflare_api_token` (ephemeral) | `STOWAGE_CLOUDFLARE_API_TOKEN`, with `dns-cloudflare` only | — |

An input left `null` is never written, so the release's default applies; the installer checks
every input it is given. The release generates its own secrets: none is given here.

Outputs: `tls`, `domains`, `names` (sorted), `inputs`, `secret_inputs` (ephemeral),
`secret_input_keys`, `urls`.

Tests, offline: `tofu init -backend=false && tofu test && sh refusals.sh` in `tests/`.
