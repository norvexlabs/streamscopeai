# Scaleway's account and location variables (stowage-deploy's Scaleway settings give them), and the
# box's server.

variable "location" {
  description = "The location variable (the descriptor's location_var): the zone the server runs in (fr-par-1)."
  type        = string
  validation {
    condition     = can(regex("^[a-z]+-[a-z]+-[0-9]+$", var.location))
    error_message = "location: a Scaleway zone, such as fr-par-1 (not a region)."
  }
}

variable "project" {
  description = "The project; empty: the account's default."
  type        = string
  default     = ""
}

variable "bucket" {
  description = "An Object Storage bucket in the zone's region: the release's disk is uploaded there and registered as the server's image. Give it or image_id: the release publishes no Scaleway image."
  type        = string
  default     = ""
}

variable "instance_type" {
  description = "The server's commercial type."
  type        = string
}

variable "image_id" {
  description = "A Scaleway image of the release's disk already in the zone (<zone>/<uuid>); empty: the one bucket registers."
  type        = string
  default     = ""
  validation {
    condition     = var.image_id != "" || var.bucket != ""
    error_message = "bucket or image_id: the release publishes no Scaleway image, so the server's comes from a bucket the disk is uploaded to, or an image already registered."
  }
}
