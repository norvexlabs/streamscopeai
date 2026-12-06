# Streamscope AI's part of every root in this package, the same file in each (a link to this one):
# the install template's variables and its call. A root gives module.streamscopeai's outputs to its
# box's seed and install.

module "streamscopeai" {
  source = "../modules/streamscopeai"

  setup_admin_email  = var.setup_admin_email
  tenant_name        = var.tenant_name
  tenant_slug        = var.tenant_slug
  tenant_admin_email = var.tenant_admin_email
  tls                = var.tls
  domains            = local.domains
  acme_email         = var.acme_email
  metrics_allow      = var.metrics_allow
  inputs             = var.inputs
  # Only with dns-cloudflare: a stack tool gives the token to every deployment whose root declares
  # it, and the template refuses one with any other TLS mode.
  cloudflare_api_token = var.tls == "dns-cloudflare" ? var.cloudflare_api_token : null
}

# The template's own variables, passed through as they are: its descriptions and checks are the
# template's (modules/streamscopeai/variables.tf).

variable "setup_admin_email" {
  description = "The platform administrator's email (SETUP_ADMIN_EMAIL)."
  type        = string
}

variable "tenant_name" {
  description = "The first organisation's name (TENANT_NAME); null: the release's default."
  type        = string
  default     = null
}

variable "tenant_slug" {
  description = "The first organisation's short name (TENANT_SLUG); null: the release's default."
  type        = string
  default     = null
}

variable "tenant_admin_email" {
  description = "The first organisation's administrator (TENANT_ADMIN_EMAIL); null: the platform administrator."
  type        = string
  default     = null
}

variable "tls" {
  description = "The front's TLS mode: acme, dns-cloudflare or internal."
  type        = string
}

variable "dns_zone" {
  description = "The DNS zone the routes are named in: <route>.<slug>.<dns_zone> (console, api, gateway, metrics-api, metrics-gateway). Ignored when domains is given."
  type        = string
  default     = null
  validation {
    condition     = var.dns_zone == null || can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", var.dns_zone))
    error_message = "dns_zone: a DNS name such as example.com (lower case, no trailing dot)."
  }
}

variable "domains" {
  description = "Route → name, in place of the names dns_zone gives: console, api, gateway, metrics-api, metrics-gateway."
  type        = map(string)
  default     = null
  validation {
    condition     = var.domains != null || var.dns_zone != null
    error_message = "domains or dns_zone: the routes need names."
  }
  validation {
    condition     = var.domains == null || length(coalesce(var.domains, {})) > 0
    error_message = "domains: at least one route → name; leave it out to name the routes from dns_zone."
  }
}

locals {
  domains = var.domains != null ? var.domains : {
    for route in ["console", "api", "gateway", "metrics-api", "metrics-gateway"] : route => "${route}.${var.slug}.${var.dns_zone}"
  }
}

variable "acme_email" {
  description = "Let's Encrypt's contact (STOWAGE_ACME_EMAIL), with acme or dns-cloudflare; null: none."
  type        = string
  default     = null
}

variable "metrics_allow" {
  description = "The sources allowed to scrape the metrics routes, as CIDRs (METRICS_ALLOW); null: none."
  type        = list(string)
  default     = null
}

variable "cloudflare_api_token" {
  description = "STOWAGE_CLOUDFLARE_API_TOKEN: required with tls = dns-cloudflare on every plan (given to the install when secret_inputs_version changes), ignored with any other mode."
  type        = string
  default     = null
  sensitive   = true
  ephemeral   = true
}

variable "plan_dry_run" {
  description = "true: a plan that changes the install runs the installer's dry run on the VM over SSH, so a release it refuses is a plan error. false: a plan never reaches the VM, and such a refusal comes at apply."
  type        = bool
  default     = false
  nullable    = false
}

output "urls" {
  description = "Where Streamscope AI answers."
  value       = module.streamscopeai.urls
}
