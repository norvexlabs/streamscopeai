# The template as a child, so its ephemeral output can be planned: `tofu test` and refusals.sh run
# here. Every variable is passed through as is.

module "t" {
  source = "../"

  setup_admin_email    = var.setup_admin_email
  tenant_name          = var.tenant_name
  tenant_slug          = var.tenant_slug
  tenant_admin_email   = var.tenant_admin_email
  tls                  = var.tls
  domains              = var.domains
  acme_email           = var.acme_email
  metrics_allow        = var.metrics_allow
  inputs               = var.inputs
  cloudflare_api_token = var.cloudflare_api_token
}

variable "setup_admin_email" { type = string }
variable "tenant_name" {
  type    = string
  default = null
}
variable "tenant_slug" {
  type    = string
  default = null
}
variable "tenant_admin_email" {
  type    = string
  default = null
}
variable "tls" { type = string }
variable "domains" { type = map(string) }
variable "acme_email" {
  type    = string
  default = null
}
variable "metrics_allow" {
  type    = list(string)
  default = null
}
variable "inputs" {
  type    = map(string)
  default = {}
}
variable "cloudflare_api_token" {
  type      = string
  default   = null
  sensitive = true
  ephemeral = true
}

output "tls" { value = module.t.tls }
output "domains" { value = module.t.domains }
output "names" { value = module.t.names }
output "inputs" { value = module.t.inputs }
output "secret_input_keys" { value = module.t.secret_input_keys }
output "urls" { value = module.t.urls }
