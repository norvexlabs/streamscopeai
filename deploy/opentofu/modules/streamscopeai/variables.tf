# What an install of Streamscope AI is given. Only what the operator decides is a variable here;
# every other input keeps the release's default, which the installer applies and checks (this
# module never restates the release's declaration).

# ── The organisation the install provisions ─────────────────────────────────────────────────────

variable "setup_admin_email" {
  description = "The platform administrator's email (SETUP_ADMIN_EMAIL): the only input an install requires."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+$", var.setup_admin_email))
    error_message = "setup_admin_email: an email address."
  }
}

variable "tenant_name" {
  description = "The first organisation's name (TENANT_NAME). null: the release's default."
  type        = string
  default     = null
}

variable "tenant_slug" {
  description = "The first organisation's short name, lower case (TENANT_SLUG). null: the release's default."
  type        = string
  default     = null
}

variable "tenant_admin_email" {
  description = "The first organisation's administrator (TENANT_ADMIN_EMAIL). null: the release's default, the platform administrator."
  type        = string
  default     = null
}

# ── How it is served ────────────────────────────────────────────────────────────────────────────

variable "tls" {
  description = "The front's TLS mode: acme (Let's Encrypt, HTTP-01: every name must reach the VM on port 80), dns-cloudflare (Let's Encrypt, DNS-01 through Cloudflare, cloudflare_api_token) or internal (a private CA, for a trial)."
  type        = string
  validation {
    condition     = contains(["acme", "dns-cloudflare", "internal"], var.tls)
    error_message = "tls: acme, dns-cloudflare or internal."
  }
}

variable "domains" {
  description = "Route → the name it is served on: console, api, gateway, metrics-api and metrics-gateway, each its own name (e.g. { console = \"admin.example.com\", api = \"api.example.com\", gateway = \"gateway.example.com\", metrics-api = \"metrics-api.example.com\", metrics-gateway = \"metrics-gw.example.com\" }). The installer checks the routes and the names."
  type        = map(string)
  nullable    = false
  validation {
    condition     = length(var.domains) > 0 && alltrue([for d in values(var.domains) : d != null && d != ""])
    error_message = "domains: route → name, every name given."
  }
}

variable "acme_email" {
  description = "The address Let's Encrypt writes to before a certificate expires (STOWAGE_ACME_EMAIL), with acme or dns-cloudflare. null: none."
  type        = string
  default     = null
  validation {
    condition     = var.acme_email == null || var.tls != "internal"
    error_message = "acme_email: only with tls = acme or dns-cloudflare."
  }
}

variable "metrics_allow" {
  description = "The sources allowed to scrape the metrics routes, as CIDRs (METRICS_ALLOW). null or empty: left out, so the release's default applies (no source)."
  type        = list(string)
  default     = null
  validation {
    condition     = var.metrics_allow == null || alltrue([for c in coalesce(var.metrics_allow, []) : can(cidrhost(c, 0))])
    error_message = "metrics_allow: each a CIDR (192.0.2.0/24, 2001:db8::/48)."
  }
}

variable "inputs" {
  description = "Any other non-secret input of the release over its default (the advanced ones: AUTH_MODE, API_DOCS_PUBLIC, RUST_LOG…). Never one this module's own variables or domains give, nor the secret token. The installer refuses a key the release does not declare."
  type        = map(string)
  default     = {}
  nullable    = false
  validation {
    condition = alltrue([for k in keys(var.inputs) : !contains([
      "SETUP_ADMIN_EMAIL", "TENANT_NAME", "TENANT_SLUG", "TENANT_ADMIN_EMAIL", "METRICS_ALLOW", "STOWAGE_ACME_EMAIL",
    ], k)])
    error_message = "inputs: SETUP_ADMIN_EMAIL, the organisation's inputs, METRICS_ALLOW and STOWAGE_ACME_EMAIL are given by this module's own variables."
  }
  # The routes' names come from domains alone, and the one secret input only as cloudflare_api_token
  # (ephemeral): a non-secret input is written into the VM's seed and the state.
  validation {
    condition = alltrue([for k in keys(var.inputs) : !contains([
      "ADMIN_DOMAIN", "API_DOMAIN", "PROXY_DOMAIN", "METRICS_API_DOMAIN", "METRICS_GATEWAY_DOMAIN", "STOWAGE_CLOUDFLARE_API_TOKEN",
    ], k)])
    error_message = "inputs: the routes' names are given by domains, and STOWAGE_CLOUDFLARE_API_TOKEN by cloudflare_api_token (ephemeral, never in the seed or the state)."
  }
  validation {
    condition     = alltrue([for v in values(var.inputs) : v != null])
    error_message = "inputs: every value is a string (leave an unset one out)."
  }
}

# ── Secrets: ephemeral, never in a plan or the state ────────────────────────────────────────────

variable "cloudflare_api_token" {
  description = "A Cloudflare API token with Zone → DNS → Edit on each name's zone (STOWAGE_CLOUDFLARE_API_TOKEN): required with tls = dns-cloudflare, refused otherwise."
  type        = string
  default     = null
  sensitive   = true
  ephemeral   = true
}
