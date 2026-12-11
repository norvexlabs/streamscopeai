# The root, offline, mocked providers: the template's names reach the box (its `names` are the
# install's domains), and its URLs the root's output. What the VM module does is its own tests'.

mock_provider "truenas" {
  mock_resource "truenas_vm" {
    defaults = { id = 7 }
  }
  mock_resource "truenas_dataset" {
    defaults = { id = "tank/vms/ssai-staging", mountpoint = "/mnt/tank/vms/ssai-staging" }
  }
  mock_resource "truenas_zvol" {
    defaults = { id = "tank/vms/ssai" }
  }
  mock_resource "truenas_vm_power" {
    defaults = { id = "7" }
  }
}

# The seed's values the install validates (a mock's random strings are no short name or host key).
mock_provider "stowage" {
  mock_resource "stowage_vm_seed" {
    defaults = {
      short_name       = "ssai"
      version          = "2026.12.24"
      known_hosts_line = "vm-seed-host-key ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDApwGRCT33yofMRQYClsnWevBPPI9KN+lmccAwu9m+lXdSS44joh/m3beqd9cZS1rqm3B/w624lPRxFBgtGSohajTnkfetmmLIViaDWKrRda9xVHMLOHBuRcdbjRA6zDA=="
      ctl_path         = "/nonexistent/ssai-stow"
      user_data        = "#cloud-config\n"
      meta_data        = "instance-id: ssai\n"
      app_gib          = 20
      disk             = { truenas = { format = "qcow2", image = "r/ssai-disk@sha256:ab", os_gib = 22, image_gib = null, disk_gib = 42, cloud_image = null } }
      disk_file        = { path = "/d/ssai.qcow2", format = "qcow2", sha256 = "ab00000000000000000000000000000000000000000000000000000000000000", image_gib = null, disk_gib = 42 }
      size = {
        cpus       = { min = 2, recommended = 4 }
        memory_mib = { min = 4096, recommended = 8192 }
        app_gib    = { min = 10, recommended = 20 }
      }
      firewall = { ssh_sources = ["203.0.113.0/24"], open_ports = [] }
    }
  }
}

variables {
  slug                     = "ssai"
  location                 = "tank"
  parent_dataset           = "vms"
  attach                   = "br0"
  gateway                  = "192.0.2.1"
  dns                      = ["192.0.2.1"]
  address                  = "192.0.2.10/24"
  ssh_sources              = ["203.0.113.0/24"]
  ssh_key_file             = "tests/id_test"
  installers               = { streamscopeai = "registry.example.net/ssai/streamscopeai-installer@sha256:1111111111111111111111111111111111111111111111111111111111111111" }
  release_public_key_files = ["tests/mock-key.pem"]
  setup_admin_email        = "ops@example.com"
  tls                      = "internal"
  domains = {
    console         = "admin.example.com"
    api             = "api.example.com"
    gateway         = "gateway.example.com"
    metrics-api     = "metrics-api.example.com"
    metrics-gateway = "metrics-gw.example.com"
  }
}

run "the_template_reaches_the_install" {
  command = plan

  assert {
    condition     = output.boxes.streamscopeai.names == tolist(["admin.example.com", "api.example.com", "gateway.example.com", "metrics-api.example.com", "metrics-gw.example.com"])
    error_message = "the box serves the template's names"
  }
  assert {
    condition     = output.urls.console == "https://admin.example.com/"
    error_message = "the root passes the template's URLs on"
  }
}

run "names_from_the_dns_zone" {
  command = plan

  variables {
    domains  = null
    dns_zone = "example.net"
  }

  assert {
    condition     = output.boxes.streamscopeai.names == tolist(["api.ssai.example.net", "console.ssai.example.net", "gateway.ssai.example.net", "metrics-api.ssai.example.net", "metrics-gateway.ssai.example.net"])
    error_message = "each route is named <route>.<slug>.<dns_zone>"
  }
}

run "no_names" {
  command = plan

  variables {
    domains = null
  }

  expect_failures = [var.domains]
}

# A stack tool gives the token to every deployment whose root declares it: one in another TLS
# mode plans as if none were given.
run "a_token_with_another_tls_mode_is_ignored" {
  command = plan

  variables {
    cloudflare_api_token = "cf-token"
  }

  assert {
    condition     = output.boxes.streamscopeai.names[0] == "admin.example.com"
    error_message = "a deployment in the internal mode plans with the token given"
  }
}


# An empty zone or an empty map names nothing: refused at plan, never a name ending in a dot.
run "an_empty_dns_zone" {
  command = plan

  variables {
    domains  = null
    dns_zone = ""
  }

  expect_failures = [var.dns_zone]
}

run "an_empty_domains_map" {
  command = plan

  variables {
    domains  = {}
    dns_zone = "example.net"
  }

  expect_failures = [var.domains]
}
