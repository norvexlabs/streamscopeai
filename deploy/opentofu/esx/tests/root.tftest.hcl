# The root, offline, mocked providers: the template's names reach the box and its URLs the root's
# output. What the VM module does is its own tests'.

mock_provider "vsphere" {
  mock_data "vsphere_datacenter" {
    defaults = { id = "datacenter-3" }
  }
  mock_data "vsphere_compute_cluster" {
    defaults = { id = "domain-c8", resource_pool_id = "resgroup-9" }
  }
  mock_data "vsphere_host" {
    defaults = { id = "host-12", resource_pool_id = "resgroup-13" }
  }
  mock_data "vsphere_datastore" {
    defaults = { id = "datastore-14" }
  }
  mock_data "vsphere_network" {
    defaults = { id = "network-15" }
  }
  mock_resource "vsphere_file" {
    defaults = { id = "[ds1] dc1/stowage/seed.iso" }
  }
  mock_resource "vsphere_virtual_machine" {
    defaults = { id = "4210a3d2-0000-4000-8000-000000000001", moid = "vm-16" }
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
      capabilities     = []
      user_data        = "#cloud-config\n"
      meta_data        = "instance-id: ssai\n"
      app_gib          = 20
      disk             = { vmware = { format = "ova", image = "r/ssai-disk@sha256:ab", os_gib = 22, image_gib = 40, disk_gib = 42, cloud_image = null } }
      disk_file        = { path = "/d/ssai.ova", format = "ova", sha256 = "ab00000000000000000000000000000000000000000000000000000000000000", image_gib = 40, disk_gib = 42 }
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
  location                 = "ds1"
  datacenter               = "dc1"
  cluster                  = "cluster1"
  esxi_host                = "esx1.example.net"
  network                  = "VM Network"
  address                  = "192.0.2.10/24"
  gateway                  = "192.0.2.1"
  dns                      = ["192.0.2.1"]
  ssh_sources              = ["203.0.113.0/24"]
  ssh_key_file             = "tests/id_test"
  installers               = { streamscopeai = "registry.example.net/ssai/streamscopeai-installer@sha256:1111111111111111111111111111111111111111111111111111111111111111" }
  release_public_key_files = ["tests/mock-key.pem"]
  setup_admin_email        = "ops@example.com"
  tls                      = "internal"
  dns_zone                 = "example.com"
}

run "the_template_reaches_the_install" {
  command = plan

  assert {
    condition     = output.boxes.streamscopeai.names == tolist(["api.ssai.example.com", "console.ssai.example.com", "gateway.ssai.example.com", "metrics-api.ssai.example.com", "metrics-gateway.ssai.example.com"])
    error_message = "the box serves the template's names"
  }
  assert {
    condition     = output.urls.console == "https://console.ssai.example.com/"
    error_message = "the root passes the template's URLs on"
  }
}
