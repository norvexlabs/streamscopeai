# What a root gives its box's seed and install, and what the operator reads.

output "tls" {
  description = "The front's TLS mode (the seed's and the install's tls)."
  value       = var.tls
}

output "domains" {
  description = "Route → name (the seed's and the install's domains)."
  value       = var.domains
}

output "names" {
  description = "The names the install serves, sorted, each once."
  value       = sort(distinct(values(var.domains)))
}

output "inputs" {
  description = "The non-secret inputs the install is given; every other input keeps the release's default."
  value       = local.inputs
}

output "secret_inputs" {
  description = "The secret inputs (the install's secret_inputs_wo); null when the TLS mode needs none."
  value       = local.secret_inputs
  ephemeral   = true

  precondition {
    # An empty token counts as none: it would reach the install and fail only at the certificate.
    condition     = (var.tls == "dns-cloudflare") == (try(length(trimspace(var.cloudflare_api_token)) > 0, false))
    error_message = "cloudflare_api_token: required with tls = dns-cloudflare (not empty), and only with it."
  }
}

output "secret_input_keys" {
  description = "The secret inputs' keys (not their values): fixed by the TLS mode."
  value       = toset(var.tls == "dns-cloudflare" ? ["STOWAGE_CLOUDFLARE_API_TOKEN"] : [])
}

output "urls" {
  description = "Where the install answers, for the routes it serves a name for."
  value = {
    for route, name in var.domains : route => (
      startswith(route, "metrics-") ? "https://${name}/metrics" : "https://${name}/"
    )
  }
}
