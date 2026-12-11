# plan_dry_run reaches the box's install: dry_run.sh reads this file's plan (an assertion cannot
# name a resource below the root). The root, offline, mocked providers.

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

run "a_plan_runs_the_dry_run_when_asked" {
  command = plan

  variables {
    plan_dry_run = true
  }
}
