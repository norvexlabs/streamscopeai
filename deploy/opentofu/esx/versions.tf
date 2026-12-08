terraform {
  required_version = ">= 1.11.0"

  # Root contract rule 1: an empty backend block, the rest given by stowage-deploy
  # (`tofu init -backend-config=…`). The state's encryption comes through TF_ENCRYPTION (rule 2).
  backend "s3" {}

  required_providers {
    vsphere = {
      source  = "vmware/vsphere"
      version = "2.18.0"
    }
    stowage = {
      source  = "norvexlabs/stowage"
      version = "0.15.1"
    }
  }
}

# vCenter and its account come from the environment (VSPHERE_SERVER, VSPHERE_USER,
# VSPHERE_PASSWORD, and VSPHERE_ALLOW_UNVERIFIED_SSL for a self-signed certificate), never from a
# file.
provider "vsphere" {}
