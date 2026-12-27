# The root contract's variables every root in this package declares (stowage-deploy gives them by
# these names), the box's settings every cloud's VM module takes beyond them (the backup's rclone
# configuration), and the release provider: the same file in each root (a link to
# this one). A root's cloud adds its own account and location variables.

variable "slug" {
  description = "The deployment's name: the VM's name, and its hostname."
  type        = string
  validation {
    condition     = can(regex("^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$", var.slug))
    error_message = "slug: 1 to 32 lower-case letters, digits and dashes, beginning with a letter, not ending with a dash."
  }
}

variable "make" {
  description = "false: the box's address reserved, its VM not made yet."
  type        = bool
  default     = true
}

variable "power" {
  description = "on or off: the VM and its install."
  type        = string
  default     = "on"
}

variable "ssh_sources" {
  description = "The CIDRs the VM's SSH answers."
  type        = list(string)
}

variable "ssh_key_file" {
  description = "The operator's SSH private key; its .pub is the seed's."
  type        = string
  default     = "~/.ssh/id_ed25519"
}

variable "user" {
  description = "The VM's SSH user."
  type        = string
  default     = "ops"
}

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "installers" {
  description = "Box name → installer by digest: { streamscopeai = \"<prefix>/streamscopeai-installer@sha256:…\" }."
  type        = map(string)
}

variable "release_version" {
  description = "The release the box runs; null: the one its disk carries."
  type        = string
  default     = null
}

variable "inputs" {
  description = "Any other non-secret input of the release over its default (a stack tool's --input); {} when none."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "secret_inputs_version" {
  description = "Raise it to give the secret inputs again."
  type        = number
  default     = null
}

variable "secret_rotations" {
  description = "Generated secret → a number; changing it rotates that secret."
  type        = map(number)
  default     = null
}

variable "backup" {
  type = object({
    recipients     = list(string)
    destination    = optional(string)
    keep_local     = optional(number)
    retention_days = optional(number)
    schedule       = optional(string)
    profile        = optional(string)
  })
  default = null
}

variable "backup_rclone_config" {
  description = "The rclone configuration backup.destination's remote is read from; raise backup_rclone_config_version to give it again."
  type        = string
  default     = null
  sensitive   = true
  ephemeral   = true
}

variable "backup_rclone_config_version" {
  type    = number
  default = null
}

variable "secrets_export" {
  description = "Box name → its decrypted secrets export, at a restore only."
  type        = map(string)
  default     = null
  sensitive   = true
  ephemeral   = true
}

variable "restore_pending" {
  type    = bool
  default = false
}

variable "registry_pull_user" {
  type    = string
  default = null
}

variable "registry_pull_password" {
  type      = string
  default   = null
  sensitive = true
}

variable "release_public_key_files" {
  description = "What a release must be signed by, as files on the operator's machine: the identity of the release workflow (JSON), or a public key (PEM) for a release up to 2026.12.87. Required: this package carries no trust of its own."
  type        = list(string)
  validation {
    condition     = length(var.release_public_key_files) > 0
    error_message = "release_public_key_files: one file at least."
  }
}

variable "disk_dir" {
  description = "Where a release's disk is written before the VM is made from it."
  type        = string
  default     = "~/.cache/terraform-stowage-vm/disks"
}

# The release registry's pull account; every installer must be signed by one of the files' workflows or keys.
provider "stowage" {
  username    = var.registry_pull_user
  password    = var.registry_pull_password
  public_keys = [for f in var.release_public_key_files : file(pathexpand(f))]
}
