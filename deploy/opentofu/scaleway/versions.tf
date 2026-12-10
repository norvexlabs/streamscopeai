terraform {
  required_version = ">= 1.11.0"

  # Root contract rule 1: an empty backend block, the rest given by stowage-deploy
  # (`tofu init -backend-config=…`). The state's encryption comes through TF_ENCRYPTION (rule 2).
  backend "s3" {}

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "2.93.0"
    }
    stowage = {
      source  = "norvexlabs/stowage"
      version = "0.17.0"
    }
  }
}

# The account comes from the environment (SCW_ACCESS_KEY, SCW_SECRET_KEY), never from a file.
provider "scaleway" {
  zone       = var.location
  region     = regex("^([a-z]+-[a-z]+)-[0-9]+$", var.location)[0]
  project_id = var.project == "" ? null : var.project
}
