terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
    null = {
      source  = "hashicorp/null"
      version = "~> 3.2"
    }
  }
}

provider "azurerm" {
  features {}
  # Auth picked up from env automatically:
  #   az login                          (interactive)
  #   ARM_CLIENT_ID / ARM_CLIENT_SECRET (service principal)
  #   ARM_USE_MSI=true                  (managed identity)
}
