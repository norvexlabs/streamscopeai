# Streamscope AI on VMware vSphere (ESXi): one box, its VM made by terraform-stowage-vm, its install
# given what the template decides (streamscopeai.tf).

module "box" {
  source = "../modules/vm/modules/vsphere"

  # This call's address in the root: every address in the box starts with it.
  self_address   = "module.box"
  make           = var.make
  power          = var.power
  power_ctl_path = var.power_ctl_path

  name       = var.slug
  hostname   = var.slug
  datacenter = var.datacenter
  cluster    = var.cluster
  esxi_host  = var.esxi_host
  datastore  = var.location
  folder     = var.folder
  network    = var.network
  address    = var.address
  gateway    = var.gateway
  dns        = var.dns
  disk_dir   = var.disk_dir

  installer           = var.installers["streamscopeai"]
  release_version     = var.release_version
  user                = var.user
  ssh_key_file        = var.ssh_key_file
  ssh_sources         = var.ssh_sources
  deletion_protection = var.deletion_protection
  plan_dry_run        = var.plan_dry_run

  tls                          = module.streamscopeai.tls
  domains                      = module.streamscopeai.domains
  inputs                       = module.streamscopeai.inputs
  secret_inputs                = module.streamscopeai.secret_inputs
  secret_inputs_version        = var.secret_inputs_version
  secret_rotations             = var.secret_rotations
  backup                       = var.backup
  backup_rclone_config         = var.backup_rclone_config
  backup_rclone_config_version = var.backup_rclone_config_version
  secrets_export               = var.secrets_export == null ? null : lookup(var.secrets_export, "streamscopeai", null)
  restore_pending              = var.restore_pending
}
