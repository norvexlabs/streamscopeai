terraform {
  required_version = ">= 1.11.0"

  # Root contract rule 1: an empty backend block, the rest given by stowage-deploy
  # (`tofu init -backend-config=…`). The state's encryption comes through TF_ENCRYPTION (rule 2).
  backend "s3" {}

  required_providers {
    truenas = {
      source  = "truenas/truenas"
      version = "1.9.3"
    }
    stowage = {
      source  = "norvexlabs/stowage"
      version = "0.14.0"
    }
  }
}

# The host's endpoint and API key come from the environment (TRUENAS_ENDPOINT, TRUENAS_API_KEY),
# never from a file.
provider "truenas" {
  insecure = var.insecure
}
