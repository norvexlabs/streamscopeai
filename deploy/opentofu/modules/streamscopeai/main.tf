# Streamscope AI's install, whatever its host: the TLS mode, the names and the inputs a box's
# install is given. A root makes the VM and gives these outputs to its seed and install.
#
# Invariant: an input the operator did not give is left out, never written empty — the release's
# default then applies, and the installer is the one place that knows it.

locals {
  given = {
    SETUP_ADMIN_EMAIL  = var.setup_admin_email
    TENANT_NAME        = var.tenant_name
    TENANT_SLUG        = var.tenant_slug
    TENANT_ADMIN_EMAIL = var.tenant_admin_email
    METRICS_ALLOW      = length(coalesce(var.metrics_allow, [])) == 0 ? null : join(",", var.metrics_allow)
    STOWAGE_ACME_EMAIL = var.acme_email
  }

  inputs = merge(var.inputs, { for k, v in local.given : k => v if v != null })

  # The secret inputs' keys are fixed by the TLS mode, never by a secret's presence: a key set
  # decided by an ephemeral value would be ephemeral itself.
  secret_inputs = var.tls == "dns-cloudflare" ? { STOWAGE_CLOUDFLARE_API_TOKEN = var.cloudflare_api_token } : null
}
