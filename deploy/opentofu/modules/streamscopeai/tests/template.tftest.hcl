# Plans the template through this directory's root (`tofu test` run here): what a box's install is
# given. Nothing runs and nothing is made. The refusals are the template's variables' and outputs'
# own, which `expect_failures` cannot name below the root: refusals.sh.

variables {
  setup_admin_email = "ops@example.com"
  tls               = "internal"
  domains = {
    console         = "admin.example.com"
    api             = "api.example.com"
    gateway         = "gateway.example.com"
    metrics-api     = "metrics-api.example.com"
    metrics-gateway = "metrics-gw.example.com"
  }
}

run "only_what_is_given" {
  command = plan

  assert {
    condition     = output.inputs == { SETUP_ADMIN_EMAIL = "ops@example.com" }
    error_message = "An input not given must be left out, so the release's default applies."
  }
  assert {
    condition     = output.names == tolist(["admin.example.com", "api.example.com", "gateway.example.com", "metrics-api.example.com", "metrics-gw.example.com"])
    error_message = "names: the domains' values, sorted."
  }
  assert {
    condition     = output.urls["metrics-api"] == "https://metrics-api.example.com/metrics" && output.urls.console == "https://admin.example.com/"
    error_message = "urls: a metrics route's ends in /metrics, any other's in /."
  }
  assert {
    condition     = length(output.secret_input_keys) == 0
    error_message = "internal TLS gives no secret input."
  }
}

# An empty list gives no source, as null does: left out, never written empty.
run "an_empty_metrics_allow_is_left_out" {
  command = plan

  variables {
    metrics_allow = []
  }

  assert {
    condition     = !contains(keys(output.inputs), "METRICS_ALLOW")
    error_message = "metrics_allow = [] must leave METRICS_ALLOW out, as null does."
  }
}

run "given_inputs" {
  command = plan

  variables {
    tenant_name        = "Acme"
    tenant_slug        = "acme"
    tenant_admin_email = "admin@acme.example"
    metrics_allow      = ["192.0.2.0/24", "2001:db8::/48"]
    inputs             = { AUTH_MODE = "header" }
  }

  assert {
    condition = output.inputs == {
      SETUP_ADMIN_EMAIL  = "ops@example.com"
      TENANT_NAME        = "Acme"
      TENANT_SLUG        = "acme"
      TENANT_ADMIN_EMAIL = "admin@acme.example"
      METRICS_ALLOW      = "192.0.2.0/24,2001:db8::/48"
      AUTH_MODE          = "header"
    }
    error_message = "Every given input reaches the install, METRICS_ALLOW comma-joined."
  }
}

run "dns_cloudflare_with_token" {
  command = plan

  variables {
    tls                  = "dns-cloudflare"
    acme_email           = "certs@example.com"
    cloudflare_api_token = "token-value"
  }

  assert {
    condition     = output.tls == "dns-cloudflare" && output.inputs.STOWAGE_ACME_EMAIL == "certs@example.com"
    error_message = "dns-cloudflare with its token plans, the ACME contact given."
  }
  assert {
    condition     = output.secret_input_keys == toset(["STOWAGE_CLOUDFLARE_API_TOKEN"])
    error_message = "dns-cloudflare gives the install its token as a secret input."
  }
}
