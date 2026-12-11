# The root, offline, mocked providers: the server's image is given, since the release publishes
# none for Scaleway. What the VM module does is its own tests'.

mock_provider "scaleway" {
  mock_data "scaleway_instance_server_type" {
    defaults = { cpu = 4, ram = 8589934592 }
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
      disk             = { scaleway = { format = "qcow2", image = "r/ssai-disk@sha256:ab", os_gib = 22, image_gib = null, disk_gib = 42, cloud_image = null } }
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
  location                 = "fr-par-1"
  instance_type            = "DEV1-S"
  ssh_sources              = ["203.0.113.0/24"]
  ssh_key_file             = "tests/id_test"
  installers               = { streamscopeai = "registry.example.net/ssai/streamscopeai-installer@sha256:1111111111111111111111111111111111111111111111111111111111111111" }
  release_public_key_files = ["tests/mock-key.pem"]
  setup_admin_email        = "ops@example.com"
  tls                      = "internal"
  dns_zone                 = "example.com"
}

run "an_image_given" {
  command = plan

  variables {
    image_id = "fr-par-1/11111111-1111-1111-1111-111111111111"
  }

  assert {
    condition     = output.urls.console == "https://console.ssai.example.com/"
    error_message = "the root plans with the server's image given"
  }
}

run "no_image" {
  command         = plan
  expect_failures = [var.image_id]
}

run "a_region_is_not_a_zone" {
  command = plan
  variables {
    image_id = "fr-par-1/00000000-0000-0000-0000-000000000000"
    location = "fr-par"
  }
  expect_failures = [var.location]
}
