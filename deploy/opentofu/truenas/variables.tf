# TrueNAS SCALE's account and location variables (stowage-deploy's TrueNAS settings give them),
# and the box's address.

variable "location" {
  description = "The location variable (the descriptor's location_var): the pool the VM's zvol is made in."
  type        = string
}

variable "parent_dataset" {
  description = "The dataset the VM's zvol is made under."
  type        = string
}

variable "attach" {
  description = "The bridge the VM's NIC attaches to."
  type        = string
}

variable "gateway" {
  description = "The network's IPv4 gateway."
  type        = string
}

variable "dns" {
  description = "The network's DNS servers, IPv4."
  type        = list(string)
}

variable "insecure" {
  description = "The host's certificate is self-signed (TrueNAS's provider and the box's steps; the stop before a destroy reads TRUENAS_INSECURE_SKIP_VERIFY from the environment)."
  type        = bool
  default     = false
}

variable "address" {
  description = "The VM's static IPv4 address with its prefix, out of every DHCP pool (192.0.2.10/24)."
  type        = string
}
