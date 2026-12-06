# vSphere's inventory and location variables (the operator gives them: the descriptor names no
# vSphere root), and the box's address. The VM runs while it exists: vSphere's power state cannot be planned, so
# power = "off" is refused at plan.

variable "location" {
  description = "The location variable (the descriptor's location_var): the datastore the VM's disk and seed ISO go on."
  type        = string
}

variable "datacenter" {
  description = "The datacenter the VM is made in."
  type        = string
}

variable "cluster" {
  description = "The compute cluster; null: esxi_host's own resource pool."
  type        = string
  default     = null
}

variable "esxi_host" {
  description = "The ESXi host the VM is deployed through."
  type        = string
}

variable "folder" {
  description = "The VM folder, relative to the datacenter's VM folder; null: the datacenter's root."
  type        = string
  default     = null
}

variable "network" {
  description = "The port group the VM's NIC attaches to."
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

variable "address" {
  description = "The VM's static IPv4 address with its prefix, out of every DHCP pool (192.0.2.10/24)."
  type        = string
}
